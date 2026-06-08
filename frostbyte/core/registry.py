import struct
from datetime import datetime, timezone

def filetime_to_datetime(ft):
    """Convert Windows FILETIME (64-bit integer, 100-nanosecond intervals since Jan 1, 1601) to datetime."""
    if ft == 0 or ft == 0xffffffffffffffff:
        return None
    try:
        # 116444736000000000 is the number of 100-ns intervals between 1601-01-01 and 1970-01-01
        us = (ft - 116444736000000000) // 10
        return datetime.fromtimestamp(us / 1000000.0, tz=timezone.utc)
    except Exception:
        return None

class NKCell:
    def __init__(self, offset, data):
        self.offset = offset
        # NK signature is 'nk' (0x6b6e)
        self.signature = data[0:2]
        self.flags = struct.unpack('<H', data[2:4])[0]
        self.last_written = struct.unpack('<Q', data[4:12])[0]
        self.parent_offset = struct.unpack('<I', data[16:20])[0]
        self.num_subkeys = struct.unpack('<I', data[20:24])[0]
        self.subkey_list_offset = struct.unpack('<I', data[28:32])[0]
        self.num_values = struct.unpack('<I', data[36:40])[0]
        self.value_list_offset = struct.unpack('<I', data[40:44])[0]
        self.name_len = struct.unpack('<H', data[72:74])[0]
        self.class_name_len = struct.unpack('<H', data[74:76])[0]
        
        # Name encoding depends on flags (0x0020 means name is ASCII, otherwise UTF-16LE)
        name_bytes = data[76:76 + self.name_len]
        if self.flags & 0x0020:
            self.name = name_bytes.decode('ascii', errors='ignore')
        else:
            self.name = name_bytes.decode('utf-16-le', errors='ignore')
            
    def __repr__(self):
        return f"<NKCell: {self.name} ({self.num_subkeys} subkeys, {self.num_values} values)>"

class VKCell:
    def __init__(self, offset, data):
        self.offset = offset
        # VK signature is 'vk' (0x6b76)
        self.signature = data[0:2]
        self.name_len = struct.unpack('<H', data[2:4])[0]
        self.data_len = struct.unpack('<I', data[4:8])[0]
        self.data_offset = struct.unpack('<I', data[8:12])[0]
        self.data_type = struct.unpack('<I', data[12:16])[0]
        self.flags = struct.unpack('<H', data[16:18])[0]
        
        # Name is stored starting at offset 20. If flags & 1, name is ASCII, else UTF-16LE.
        # If name_len is 0, it is the (Default) value.
        if self.name_len == 0:
            self.name = "(Default)"
        else:
            name_bytes = data[20:20 + self.name_len]
            if self.flags & 0x0001:
                self.name = name_bytes.decode('ascii', errors='ignore')
            else:
                self.name = name_bytes.decode('utf-16-le', errors='ignore')

    def __repr__(self):
        return f"<VKCell: {self.name} (type {self.data_type}, len {self.data_len})>"

class RegistryHive:
    def __init__(self, filepath):
        self.filepath = filepath
        self.cells = {} # Map of offset -> parsed cell
        self.root_cell_offset = 0
        self.hbins_offset = 4096
        
    def parse(self):
        with open(self.filepath, 'rb') as f:
            header = f.read(4096)
            if len(header) < 4096:
                raise ValueError("Registry hive header too short")
                
            sig = header[0:4]
            if sig != b'regf':
                raise ValueError(f"Invalid registry signature: {sig}")
                
            self.root_cell_offset = struct.unpack('<I', header[36:40])[0]
            hbins_size = struct.unpack('<I', header[40:44])[0]
            
            # Read hbins
            f.seek(self.hbins_offset)
            hbin_data = f.read(hbins_size)
            
            # Parse cells in hbins
            offset = 0
            while offset < len(hbin_data):
                if offset + 16 > len(hbin_data):
                    break
                hbin_sig = hbin_data[offset:offset+4]
                if hbin_sig != b'hbin':
                    # Sometimes hives are padded or end early, break out
                    break
                    
                hbin_size = struct.unpack('<I', hbin_data[offset+8:offset+12])[0]
                
                # Iterate through cells inside this hbin (skip hbin header of 32 bytes)
                cell_offset = offset + 32
                hbin_end = offset + hbin_size
                
                while cell_offset < hbin_end:
                    if cell_offset + 4 > len(hbin_data):
                        break
                    cell_size_raw = struct.unpack('<i', hbin_data[cell_offset:cell_offset+4])[0]
                    if cell_size_raw == 0:
                        break # Padded / empty cell space
                        
                    cell_size = abs(cell_size_raw)
                    if cell_offset + cell_size > len(hbin_data):
                        break
                        
                    # Registry offsets refer to offset from the start of hbins (which is 0 inside hbin_data)
                    relative_offset = cell_offset
                    
                    # Check if allocated cell (cell_size_raw < 0)
                    if cell_size_raw < 0:
                        cell_bytes = hbin_data[cell_offset+4:cell_offset+cell_size]
                        sig_bytes = cell_bytes[0:2]
                        if sig_bytes == b'nk':
                            self.cells[relative_offset] = NKCell(relative_offset, cell_bytes)
                        elif sig_bytes == b'vk':
                            self.cells[relative_offset] = VKCell(relative_offset, cell_bytes)
                        else:
                            # Other cell types (lf, lh, li, ri, db, data cells)
                            self.cells[relative_offset] = cell_bytes
                    else:
                        # Free cell
                        pass
                        
                    cell_offset += cell_size
                
                offset += hbin_size

    def get_cell(self, offset):
        return self.cells.get(offset)

    @property
    def root_key(self):
        return self.get_cell(self.root_cell_offset)

    def find_key(self, path, current_key=None):
        """Find NKCell by path like 'Root\\InventoryApplicationFile' (case-insensitive)."""
        if current_key is None:
            current_key = self.root_key
            if not current_key:
                return None
                
        parts = path.strip('\\').split('\\')
        if not parts or parts[0] == '':
            return current_key
            
        # Check if first part matches current key name (optional if resolving from root)
        if current_key.name.lower() == parts[0].lower():
            if len(parts) == 1:
                return current_key
            parts = parts[1:]
            
        current = current_key
        for part in parts:
            found = False
            for subkey in self.get_subkeys(current):
                if subkey.name.lower() == part.lower():
                    current = subkey
                    found = True
                    break
            if not found:
                return None
        return current

    def get_subkeys(self, nk_cell):
        """Resolve and yield NKCells for all subkeys of a given NKCell."""
        if not nk_cell or nk_cell.num_subkeys == 0:
            return
            
        list_cell = self.get_cell(nk_cell.subkey_list_offset)
        if not list_cell or isinstance(list_cell, NKCell) or isinstance(list_cell, VKCell):
            return
            
        yield from self._resolve_subkey_list(list_cell)

    def _resolve_subkey_list(self, list_bytes):
        """Recursively parses lf, lh, li, ri list cells and returns offsets of subkeys."""
        if len(list_bytes) < 4:
            return
            
        sig = list_bytes[0:2]
        count = struct.unpack('<H', list_bytes[2:4])[0]
        
        if sig in (b'lf', b'lh'):
            # Array of (nk_offset, hash)
            offset = 4
            for _ in range(count):
                if offset + 8 > len(list_bytes):
                    break
                nk_offset = struct.unpack('<I', list_bytes[offset:offset+4])[0]
                cell = self.get_cell(nk_offset)
                if cell and isinstance(cell, NKCell):
                    yield cell
                offset += 8
        elif sig == b'li':
            # Array of nk_offset
            offset = 4
            for _ in range(count):
                if offset + 4 > len(list_bytes):
                    break
                nk_offset = struct.unpack('<I', list_bytes[offset:offset+4])[0]
                cell = self.get_cell(nk_offset)
                if cell and isinstance(cell, NKCell):
                    yield cell
                offset += 4
        elif sig == b'ri':
            # Array of list_offsets (indirect)
            offset = 4
            for _ in range(count):
                if offset + 4 > len(list_bytes):
                    break
                sublist_offset = struct.unpack('<I', list_bytes[offset:offset+4])[0]
                sublist_bytes = self.get_cell(sublist_offset)
                if sublist_bytes and not isinstance(sublist_bytes, (NKCell, VKCell)):
                    yield from self._resolve_subkey_list(sublist_bytes)
                offset += 4

    def get_values(self, nk_cell):
        """Yield VKCells for all values of a given NKCell."""
        if not nk_cell or nk_cell.num_values == 0:
            return
            
        list_bytes = self.get_cell(nk_cell.value_list_offset)
        if not list_bytes or isinstance(list_bytes, (NKCell, VKCell)):
            return
            
        # Value list is an array of 4-byte VKCell offsets
        count = nk_cell.num_values
        for i in range(count):
            offset = i * 4
            if offset + 4 > len(list_bytes):
                break
            vk_offset = struct.unpack('<I', list_bytes[offset:offset+4])[0]
            cell = self.get_cell(vk_offset)
            if cell and isinstance(cell, VKCell):
                yield cell

    def get_value(self, nk_cell, name):
        """Find VKCell by name (case-insensitive)."""
        name_lower = name.lower()
        for vk in self.get_values(nk_cell):
            if vk.name.lower() == name_lower:
                return vk
        return None

    def get_value_data(self, vk_cell):
        """Retrieve and decode data from a VKCell."""
        if not vk_cell:
            return None
            
        raw_len = vk_cell.data_len
        is_inline = (raw_len & 0x80000000) != 0
        data_size = raw_len & 0x7fffffff
        
        if is_inline:
            # Data is stored directly in the data_offset field
            raw_data = struct.pack('<I', vk_cell.data_offset)[:data_size]
        else:
            # Data is stored in an external data cell
            data_cell = self.get_cell(vk_cell.data_offset)
            if not data_cell or isinstance(data_cell, (NKCell, VKCell)):
                return None
            # Data cell structure: 4-byte size (negative), followed by raw data
            # Since cell_bytes is already sliced (excluding size field) in parse():
            raw_data = data_cell[:data_size]
            
        return self._decode_data(vk_cell.data_type, raw_data)

    def _decode_data(self, data_type, raw_bytes):
        """Decode registry data based on its type."""
        try:
            if data_type in (1, 2, 6): # REG_SZ, REG_EXPAND_SZ, REG_LINK
                # Typically UTF-16LE, sometimes null-terminated or ASCII depending on source
                try:
                    s = raw_bytes.decode('utf-16-le').rstrip('\x00')
                    return s
                except UnicodeDecodeError:
                    return raw_bytes.decode('ascii', errors='ignore').rstrip('\x00')
            elif data_type == 3: # REG_BINARY
                return raw_bytes
            elif data_type == 4: # REG_DWORD
                if len(raw_bytes) >= 4:
                    return struct.unpack('<I', raw_bytes[:4])[0]
                return 0
            elif data_type == 5: # REG_DWORD_BIG_ENDIAN
                if len(raw_bytes) >= 4:
                    return struct.unpack('>I', raw_bytes[:4])[0]
                return 0
            elif data_type == 7: # REG_MULTI_SZ
                # Sequence of null-terminated strings
                try:
                    content = raw_bytes.decode('utf-16-le')
                except UnicodeDecodeError:
                    content = raw_bytes.decode('ascii', errors='ignore')
                strings = content.split('\x00')
                return [s for s in strings if s]
            elif data_type == 11: # REG_QWORD
                if len(raw_bytes) >= 8:
                    return struct.unpack('<Q', raw_bytes[:8])[0]
                return 0
            else:
                return raw_bytes
        except Exception:
            return raw_bytes
