import struct
from datetime import datetime, timezone
from frostbyte.core.registry import filetime_to_datetime

class LnkParser:
    def __init__(self, filepath_or_data):
        self.filepath_or_data = filepath_or_data
        self.data = None
        self.parsed_data = {}

    def parse(self):
        if isinstance(self.filepath_or_data, str):
            with open(self.filepath_or_data, 'rb') as f:
                self.data = f.read()
        else:
            self.data = self.filepath_or_data

        if len(self.data) < 76:
            raise ValueError("LNK file too short")

        # 1. Parse Shell Link Header (76 bytes)
        header_size = struct.unpack('<I', self.data[0:4])[0]
        if header_size != 76:
            raise ValueError(f"Invalid LNK header size: {header_size}")

        clsid = self.data[4:20]
        expected_clsid = b'\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
        if clsid != expected_clsid:
            # We will log it, but proceed anyway for resiliency
            pass

        flags = struct.unpack('<I', self.data[20:24])[0]
        attrs = struct.unpack('<I', self.data[24:28])[0]
        
        c_time = struct.unpack('<Q', self.data[28:36])[0]
        a_time = struct.unpack('<Q', self.data[36:44])[0]
        m_time = struct.unpack('<Q', self.data[44:52])[0]
        
        file_size = struct.unpack('<I', self.data[52:56])[0]
        
        self.parsed_data = {
            'flags': flags,
            'attributes': attrs,
            'creation_time': filetime_to_datetime(c_time),
            'access_time': filetime_to_datetime(a_time),
            'modification_time': filetime_to_datetime(m_time),
            'target_file_size': file_size,
            'target_path': None,
            'relative_path': None,
            'working_dir': None,
            'arguments': None,
            'local_base_path': None,
            'volume_serial': None,
            'volume_type': None,
            'machine_id': None,
        }

        # 2. Extract Flags
        has_id_list = bool(flags & 0x01)
        has_link_info = bool(flags & 0x02)
        has_name = bool(flags & 0x04)
        has_rel_path = bool(flags & 0x08)
        has_working_dir = bool(flags & 0x10)
        has_args = bool(flags & 0x20)
        is_unicode = bool(flags & 0x80)

        offset = 76

        # 3. Parse LinkTargetIDList
        shell_items = []
        shell_item_path_parts = []
        if has_id_list:
            if offset + 2 <= len(self.data):
                list_size = struct.unpack('<H', self.data[offset:offset+2])[0]
                list_end = offset + 2 + list_size
                if list_end <= len(self.data):
                    idx = offset + 2
                    while idx < list_end - 2:
                        item_size = struct.unpack('<H', self.data[idx:idx+2])[0]
                        if item_size == 0 or idx + item_size > list_end:
                            break
                        
                        item_data = self.data[idx:idx+item_size]
                        if len(item_data) > 3:
                            item_type = item_data[2]
                            # Drive item (starts with 0x1f or type class)
                            if item_type == 0x1f and len(item_data) >= 25:
                                drive_letter = item_data[3:5].decode('ascii', errors='ignore')
                                if drive_letter:
                                    shell_item_path_parts.append(drive_letter)
                            # File system item (0x31 = folder, 0x32 = file)
                            elif item_type in (0x31, 0x32) and len(item_data) >= 14:
                                # Parse short name (null terminated)
                                short_name_bytes = item_data[14:]
                                short_name = short_name_bytes.split(b'\x00')[0].decode('ascii', errors='ignore')
                                
                                # Try to find long name (often stored in a Unicode block at the end)
                                long_name = None
                                beef_offset = item_data.find(b'\x04\x00\xef\xbe') # 0xbeef0004
                                if beef_offset != -1 and len(item_data) >= beef_offset + 30:
                                    # Long name is typically at beef_offset + 30 or similar
                                    # Let's search for Unicode characters
                                    u_bytes = item_data[beef_offset+14:]
                                    # Clean up and find long name
                                    # Standard offset for Unicode long name is beef_offset + 28
                                    try:
                                        # Let's scan for double null termination
                                        u_name = u_bytes.split(b'\x00\x00')[0].decode('utf-16-le', errors='ignore')
                                        if u_name:
                                            long_name = u_name
                                    except Exception:
                                        pass
                                
                                part_name = long_name or short_name
                                if part_name:
                                    shell_item_path_parts.append(part_name)
                                    
                                # Parse DOS date/time modified
                                try:
                                    dos_time = struct.unpack('<H', item_data[10:12])[0]
                                    dos_date = struct.unpack('<H', item_data[8:10])[0]
                                    if dos_date > 0:
                                        # Convert DOS date/time
                                        yr = ((dos_date >> 9) & 0x7f) + 1980
                                        mo = (dos_date >> 5) & 0x0f
                                        dy = dos_date & 0x1f
                                        hr = (dos_time >> 11) & 0x1f
                                        mi = (dos_time >> 5) & 0x3f
                                        se = (dos_time & 0x1f) * 2
                                        if 1 <= mo <= 12 and 1 <= dy <= 31:
                                            dt = datetime(yr, mo, dy, hr, mi, min(se, 59), tzinfo=timezone.utc)
                                            shell_items.append({'name': part_name, 'type': 'Folder' if item_type == 0x31 else 'File', 'modified': dt})
                                except Exception:
                                    pass
                        idx += item_size
                offset += 2 + list_size

        self.parsed_data['shell_items'] = shell_items
        if shell_item_path_parts:
            self.parsed_data['shell_item_path'] = "\\".join(shell_item_path_parts)

        # 4. Parse LinkInfo Section
        if has_link_info:
            if offset + 4 <= len(self.data):
                info_size = struct.unpack('<I', self.data[offset:offset+4])[0]
                if offset + info_size <= len(self.data):
                    self._parse_link_info(self.data[offset:offset+info_size])
                offset += info_size

        # Helper to read String Data
        def read_string(data, curr_offset):
            if curr_offset + 2 > len(data):
                return None, curr_offset
            char_count = struct.unpack('<H', data[curr_offset:curr_offset+2])[0]
            curr_offset += 2
            if is_unicode:
                byte_count = char_count * 2
                if curr_offset + byte_count > len(data):
                    return None, curr_offset
                val = data[curr_offset:curr_offset+byte_count].decode('utf-16-le', errors='ignore')
                curr_offset += byte_count
            else:
                byte_count = char_count
                if curr_offset + byte_count > len(data):
                    return None, curr_offset
                val = data[curr_offset:curr_offset+byte_count].decode('ascii', errors='ignore')
                curr_offset += byte_count
            return val, curr_offset

        # 5. Parse String Data
        if has_name:
            _, offset = read_string(self.data, offset)
        if has_rel_path:
            self.parsed_data['relative_path'], offset = read_string(self.data, offset)
        if has_working_dir:
            self.parsed_data['working_dir'], offset = read_string(self.data, offset)
        if has_args:
            self.parsed_data['arguments'], offset = read_string(self.data, offset)

        # 6. Parse Extra Data Blocks (e.g. TrackerDataBlock for NetBIOS name/MAC)
        while offset + 8 <= len(self.data):
            block_size = struct.unpack('<I', self.data[offset:offset+4])[0]
            if block_size < 4:
                break
            if offset + block_size > len(self.data):
                break
                
            block_sig = struct.unpack('<I', self.data[offset+4:offset+8])[0]
            if block_sig == 0xA0000003: # TrackerDataBlock
                # Offset 16 is NetBIOS machine name (16 bytes, null terminated ASCII)
                if block_size >= 32:
                    mac_bytes = self.data[offset+16:offset+32]
                    machine_id = mac_bytes.split(b'\x00')[0].decode('ascii', errors='ignore')
                    self.parsed_data['machine_id'] = machine_id
                
                # Extract MAC address from Volume/Target ID GUIDs inside the tracker block (typically at offset 48)
                if block_size >= 80:
                    guid_bytes = self.data[offset+48:offset+64]
                    if len(guid_bytes) == 16:
                        # Last 6 bytes of standard UUID version 1 is the MAC address node ID
                        mac = guid_bytes[10:16]
                        mac_str = ":".join(f"{b:02X}" for b in mac)
                        # Filter out blank/null MACs
                        if mac_str != "00:00:00:00:00:00":
                            self.parsed_data['mac_address'] = mac_str
            
            offset += block_size

        # Resolve primary target path
        self.parsed_data['target_path'] = self.parsed_data['local_base_path'] or self.parsed_data.get('shell_item_path') or self.parsed_data['relative_path']
        return self.parsed_data

    def _parse_link_info(self, info_bytes):
        if len(info_bytes) < 28:
            return
        
        info_header_size = struct.unpack('<I', info_bytes[4:8])[0]
        info_flags = struct.unpack('<I', info_bytes[8:12])[0]
        volume_id_offset = struct.unpack('<I', info_bytes[12:16])[0]
        local_base_path_offset = struct.unpack('<I', info_bytes[16:20])[0]
        common_path_suffix_offset = struct.unpack('<I', info_bytes[24:28])[0]

        # Extract local base path
        if local_base_path_offset != 0 and local_base_path_offset < len(info_bytes):
            path_bytes = info_bytes[local_base_path_offset:]
            path_str = path_bytes.split(b'\x00')[0].decode('ascii', errors='ignore')
            self.parsed_data['local_base_path'] = path_str

            # Parse Common Path Suffix if present
            if common_path_suffix_offset != 0 and common_path_suffix_offset < len(info_bytes):
                suffix_bytes = info_bytes[common_path_suffix_offset:]
                suffix_str = suffix_bytes.split(b'\x00')[0].decode('ascii', errors='ignore')
                if suffix_str:
                    self.parsed_data['local_base_path'] += suffix_str

        # Unicode paths support
        if info_header_size >= 36 and len(info_bytes) >= 36:
            local_base_path_offset_unicode = struct.unpack('<I', info_bytes[28:32])[0]
            if local_base_path_offset_unicode != 0 and local_base_path_offset_unicode < len(info_bytes):
                u_path_bytes = info_bytes[local_base_path_offset_unicode:]
                # Read until double-null
                u_str = ""
                for i in range(0, len(u_path_bytes) - 1, 2):
                    char_val = u_path_bytes[i:i+2]
                    if char_val == b'\x00\x00':
                        break
                    u_str += char_val.decode('utf-16-le', errors='ignore')
                if u_str:
                    self.parsed_data['local_base_path'] = u_str

        # Extract VolumeID if present
        if (info_flags & 0x01) and volume_id_offset != 0 and volume_id_offset + 16 <= len(info_bytes):
            vol_id_size = struct.unpack('<I', info_bytes[volume_id_offset:volume_id_offset+4])[0]
            if volume_id_offset + vol_id_size <= len(info_bytes):
                vol_bytes = info_bytes[volume_id_offset:volume_id_offset+vol_id_size]
                self.parsed_data['volume_type'] = struct.unpack('<I', vol_bytes[4:8])[0]
                self.parsed_data['volume_serial'] = hex(struct.unpack('<I', vol_bytes[8:12])[0])[2:].upper()
