import struct
from datetime import datetime, timezone
from frostbyte.core.registry import filetime_to_datetime

class ShimcacheDecoder:
    """Decodes the Windows AppCompatCache (Shimcache) binary blob from SYSTEM registry hive."""
    def __init__(self, raw_bytes):
        self.data = raw_bytes
        self.entries = []

    def decode(self):
        if not self.data or len(self.data) < 16:
            return []

        # Detect Windows version/magic
        magic = self.data[0:4]
        
        if magic == b'10ts':
            # Windows 10 / 11 format (10ts)
            self._decode_win10()
        elif magic == b'00ts':
            # Windows 8.1 format (00ts)
            self._decode_win81()
        else:
            # Check for Windows 7/8 magic (0xbadc0fee or 0xbaadf00d)
            val = struct.unpack('<I', magic)[0]
            if val in (0xbadc0fee, 0xbaadf00d):
                self._decode_win7()
            else:
                # Attempt to scan for '10ts' signatures in case of prepended bytes
                self._decode_win10_scan()

        return self.entries

    def _decode_win10(self):
        """Parse Windows 10/11 AppCompatCache entries using the 10ts signature sequence."""
        # Standard Win 10 header is 48 bytes (or 32, 36, 40 depending on version).
        # We can find the first '10ts' entry to be sure, or just start scanning.
        self._decode_win10_scan()

    def _decode_win10_scan(self):
        """Scans the binary data for occurrences of the '10ts' signature and parses them."""
        offset = 0
        while True:
            offset = self.data.find(b'10ts', offset)
            if offset == -1:
                break

            if offset + 14 > len(self.data):
                break

            try:
                # Entry structure:
                # Offset 0: '10ts' (4 bytes)
                # Offset 4: Unknown / Sequence (4 bytes)
                # Offset 8: Entry Size (4 bytes)
                # Offset 12: Path Length in bytes (2 bytes)
                entry_size = struct.unpack('<I', self.data[offset+8:offset+12])[0]
                path_len = struct.unpack('<H', self.data[offset+12:offset+14])[0]

                if offset + entry_size > len(self.data):
                    offset += 4
                    continue

                # Path string starts at offset 14
                path_start = offset + 14
                path_end = path_start + path_len
                if path_end > offset + entry_size:
                    offset += 4
                    continue

                path_bytes = self.data[path_start:path_end]
                path = path_bytes.decode('utf-16-le', errors='ignore')

                # Clean path (strip \??\ prefix if present)
                if path.startswith('\\??\\'):
                    path = path[4:]

                # Metadata starts immediately after the path.
                # Usually:
                # Last Modified Time: 8 bytes FILETIME
                # File Size: 8 bytes (often 0)
                # Execution Flags/Attributes: 4 bytes
                meta_offset = path_end
                
                # Align to 4 or 8 bytes if necessary, or check standard sizes.
                # Typically in Win 10, the FILETIME is right after the path.
                if meta_offset + 8 <= offset + entry_size:
                    ft = struct.unpack('<Q', self.data[meta_offset:meta_offset+8])[0]
                    last_mod = filetime_to_datetime(ft)
                else:
                    last_mod = None

                self.entries.append({
                    'path': path,
                    'last_modified': last_mod,
                    'source': 'Shimcache'
                })

                offset += entry_size # Jump to next entry
            except Exception:
                offset += 4 # Move forward and keep scanning

    def _decode_win81(self):
        """Parse Windows 8.1 (00ts) Shimcache format."""
        # Very similar to Win 10, entries are marked by '00ts'
        offset = 0
        while True:
            offset = self.data.find(b'00ts', offset)
            if offset == -1:
                break

            if offset + 14 > len(self.data):
                break

            try:
                entry_size = struct.unpack('<I', self.data[offset+8:offset+12])[0]
                path_len = struct.unpack('<H', self.data[offset+12:offset+14])[0]

                if offset + entry_size > len(self.data):
                    offset += 4
                    continue

                path_start = offset + 14
                path_end = path_start + path_len
                path = self.data[path_start:path_end].decode('utf-16-le', errors='ignore')
                if path.startswith('\\??\\'):
                    path = path[4:]

                meta_offset = path_end
                if meta_offset + 8 <= offset + entry_size:
                    ft = struct.unpack('<Q', self.data[meta_offset:meta_offset+8])[0]
                    last_mod = filetime_to_datetime(ft)
                else:
                    last_mod = None

                self.entries.append({
                    'path': path,
                    'last_modified': last_mod,
                    'source': 'Shimcache'
                })
                offset += entry_size
            except Exception:
                offset += 4

    def _decode_win7(self):
        """Parse Windows 7 (magic 0xbadc0fee) Shimcache format (64-bit entries)."""
        if len(self.data) < 128:
            return

        try:
            num_entries = struct.unpack('<I', self.data[4:8])[0]
            # Header is 128 bytes
            entry_offset = 128
            entry_size = 48 # Windows 7 64-bit Shimcache entry size
            
            for _ in range(num_entries):
                if entry_offset + entry_size > len(self.data):
                    break
                
                # UNICODE_STRING: Length (2 bytes), MaxLength (2 bytes), Padding (4 bytes), Buffer offset (8 bytes)
                path_len = struct.unpack('<H', self.data[entry_offset:entry_offset+2])[0]
                path_ptr = struct.unpack('<Q', self.data[entry_offset+8:entry_offset+16])[0]
                
                ft = struct.unpack('<Q', self.data[entry_offset+16:entry_offset+24])[0]
                last_mod = filetime_to_datetime(ft)
                
                # Resolve path from pointer offset (path pointers are relative to start of database)
                if path_ptr > 0 and path_ptr + path_len <= len(self.data):
                    path = self.data[path_ptr:path_ptr+path_len].decode('utf-16-le', errors='ignore')
                    if path.startswith('\\??\\'):
                        path = path[4:]
                    
                    self.entries.append({
                        'path': path,
                        'last_modified': last_mod,
                        'source': 'Shimcache'
                    })
                
                entry_offset += entry_size
        except Exception:
            pass
