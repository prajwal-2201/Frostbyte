import struct
from frostbyte.core.lnk import LnkParser
from frostbyte.core.registry import filetime_to_datetime

class OLECFParser:
    """A lightweight, native parser for OLE Compound Files (OLECF) to extract streams (such as LNKs in AutomaticDestinations)."""
    def __init__(self, data):
        self.data = data
        self.sectors = []
        self.sector_size = 512
        self.mini_sector_size = 64
        self.fat = []
        self.mini_fat = []
        self.directory_entries = []
        self.mini_stream = b''

    def parse(self):
        if len(self.data) < 512:
            raise ValueError("OLECF too short")
        
        # Verify signature
        sig = self.data[0:8]
        if sig != b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1':
            raise ValueError(f"Invalid OLECF signature: {sig}")

        # Sector Shift
        sec_shift = struct.unpack('<H', self.data[30:32])[0]
        self.sector_size = 1 << sec_shift
        
        mini_sec_shift = struct.unpack('<H', self.data[32:34])[0]
        self.mini_sector_size = 1 << mini_sec_shift

        # Number of FAT sectors
        num_fat_sectors = struct.unpack('<I', self.data[44:48])[0]
        first_dir_sector = struct.unpack('<I', self.data[48:52])[0]
        mini_fat_first_sector = struct.unpack('<I', self.data[60:64])[0]
        num_mini_fat_sectors = struct.unpack('<I', self.data[64:68])[0]
        difat_first_sector = struct.unpack('<I', self.data[68:72])[0]
        num_difat_sectors = struct.unpack('<I', self.data[72:76])[0]

        # Read sectors
        self.sectors = [self.data[i:i+self.sector_size] for i in range(512, len(self.data), self.sector_size)]

        # Read DIFAT (Double Indirect FAT) to find all FAT sectors
        fat_sector_indices = []
        # Header has 109 DIFAT entries
        for i in range(109):
            offset = 76 + (i * 4)
            idx = struct.unpack('<I', self.data[offset:offset+4])[0]
            if idx == 0xFFFFFFFF or idx == 0xFFFFFFFE:
                break
            fat_sector_indices.append(idx)

        # Handle additional DIFAT sectors if needed
        curr_difat_sec = difat_first_sector
        while curr_difat_sec != 0xFFFFFFFE and curr_difat_sec < len(self.sectors):
            sec_data = self.sectors[curr_difat_sec]
            # First sector_size - 4 bytes are FAT indices, last 4 is next DIFAT sector index
            num_entries = (self.sector_size - 4) // 4
            for i in range(num_entries):
                idx = struct.unpack('<I', sec_data[i*4:(i+1)*4])[0]
                if idx == 0xFFFFFFFF or idx == 0xFFFFFFFE:
                    break
                fat_sector_indices.append(idx)
            curr_difat_sec = struct.unpack('<I', sec_data[-4:])[0]

        # Read FAT sectors and rebuild the FAT array
        self.fat = []
        for fat_sec_idx in fat_sector_indices:
            if fat_sec_idx < len(self.sectors):
                sec_data = self.sectors[fat_sec_idx]
                for i in range(self.sector_size // 4):
                    self.fat.append(struct.unpack('<I', sec_data[i*4:(i+1)*4])[0])

        # Walk a sector chain
        def get_sector_chain(start_sector):
            chain = []
            curr = start_sector
            visited = set()
            while curr != 0xFFFFFFFE and curr != 0xFFFFFFFF and curr < len(self.sectors):
                if curr in visited:
                    break # Loop protection
                visited.add(curr)
                chain.append(curr)
                if curr < len(self.fat):
                    curr = self.fat[curr]
                else:
                    break
            return chain

        # Read Directory Entries
        dir_chain = get_sector_chain(first_dir_sector)
        dir_data = b''.join([self.sectors[idx] for idx in dir_chain])
        
        # Directory entries are 128 bytes each
        for i in range(0, len(dir_data), 128):
            entry_bytes = dir_data[i:i+128]
            if len(entry_bytes) < 128:
                break
            # Name
            name_len = struct.unpack('<H', entry_bytes[64:66])[0]
            name = ""
            if name_len > 2:
                name = entry_bytes[0:name_len-2].decode('utf-16-le', errors='ignore')
            entry_type = entry_bytes[66] # 1=Storage, 2=Stream, 5=Root
            start_sec = struct.unpack('<I', entry_bytes[116:120])[0]
            stream_sz = struct.unpack('<Q', entry_bytes[120:128])[0]
            
            self.directory_entries.append({
                'name': name,
                'type': entry_type,
                'start_sector': start_sec,
                'size': stream_sz
            })

        # Load Mini FAT
        if mini_fat_first_sector != 0xFFFFFFFE:
            mini_fat_chain = get_sector_chain(mini_fat_first_sector)
            mini_fat_data = b''.join([self.sectors[idx] for idx in mini_fat_chain])
            for i in range(0, len(mini_fat_data), 4):
                if i + 4 <= len(mini_fat_data):
                    self.mini_fat.append(struct.unpack('<I', mini_fat_data[i:i+4])[0])

        # Load Mini Stream from Root Entry (Directory Index 0)
        if self.directory_entries:
            root_entry = self.directory_entries[0]
            root_chain = get_sector_chain(root_entry['start_sector'])
            self.mini_stream = b''.join([self.sectors[idx] for idx in root_chain])

        # Extract streams
        self.streams = {}
        for entry in self.directory_entries:
            if entry['type'] == 2: # Stream
                stream_size = entry['size']
                start_sec = entry['start_sector']
                if stream_size == 0:
                    self.streams[entry['name']] = b''
                elif stream_size >= 4096:
                    # Regular Stream
                    chain = get_sector_chain(start_sec)
                    stream_data = b''.join([self.sectors[idx] for idx in chain])[:stream_size]
                    self.streams[entry['name']] = stream_data
                else:
                    # Mini Stream
                    if not self.mini_stream:
                        chain = get_sector_chain(start_sec)
                        stream_data = b''.join([self.sectors[idx] for idx in chain])[:stream_size]
                        self.streams[entry['name']] = stream_data
                    else:
                        mini_chain = []
                        curr = start_sec
                        visited = set()
                        while curr != 0xFFFFFFFE and curr != 0xFFFFFFFF:
                            if curr in visited:
                                break
                            visited.add(curr)
                            mini_chain.append(curr)
                            if curr < len(self.mini_fat):
                                curr = self.mini_fat[curr]
                            else:
                                break
                        
                        mini_stream_data = b''
                        for idx in mini_chain:
                            offset = idx * self.mini_sector_size
                            if offset + self.mini_sector_size <= len(self.mini_stream):
                                mini_stream_data += self.mini_stream[offset:offset+self.mini_sector_size]
                        self.streams[entry['name']] = mini_stream_data[:stream_size]

        return self.streams

class JumplistParser:
    """Parses AutomaticDestinations (OLECF) and CustomDestinations (Sequential LNK carving) Jump Lists."""
    def __init__(self, filepath):
        self.filepath = filepath
        self.items = []
        self.dest_list_entries = []

    def parse(self):
        with open(self.filepath, 'rb') as f:
            data = f.read()

        if not data:
            return []

        # Check signature to distinguish AutomaticDestinations (OLECF) from CustomDestinations
        if data[0:8] == b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1':
            # AutomaticDestinations (OLECF)
            try:
                ole = OLECFParser(data)
                streams = ole.parse()
                
                # 1. Parse DestList stream if present
                if 'DestList' in streams:
                    self._parse_dest_list(streams['DestList'])
                
                # 2. Parse LNK streams
                for stream_name, stream_bytes in streams.items():
                    if len(stream_bytes) >= 76 and stream_bytes[0:4] == b'\x4c\x00\x00\x00':
                        try:
                            lnk = LnkParser(stream_bytes)
                            parsed_lnk = lnk.parse()
                            parsed_lnk['jumplist_source'] = self.filepath
                            parsed_lnk['jumplist_stream'] = stream_name
                            
                            # Correlate with DestList entry (stream name corresponds to entry ID in hex or decimal)
                            try:
                                stream_id = int(stream_name, 16)
                                for dl in self.dest_list_entries:
                                    if dl['entry_id'] == stream_id:
                                        parsed_lnk['jumplist_access_count'] = dl['access_count']
                                        parsed_lnk['jumplist_last_mod'] = dl['last_mod']
                                        parsed_lnk['jumplist_pin_status'] = dl['pin_status']
                                        break
                            except ValueError:
                                pass
                                
                            self.items.append(parsed_lnk)
                        except Exception:
                            pass
            except Exception:
                pass
        else:
            # CustomDestinations or Carved LNK files
            lnk_sig = b'\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46'
            offset = 0
            while True:
                idx = data.find(lnk_sig, offset)
                if idx == -1:
                    break
                
                try:
                    lnk = LnkParser(data[idx:])
                    parsed_lnk = lnk.parse()
                    parsed_lnk['jumplist_source'] = self.filepath
                    parsed_lnk['jumplist_offset'] = idx
                    self.items.append(parsed_lnk)
                except Exception:
                    pass
                
                offset = idx + 20 # Advance past signature

        return self.items

    def _parse_dest_list(self, dest_bytes):
        """Parses the DestList stream in AutomaticDestinations Jump Lists."""
        if len(dest_bytes) < 32:
            return

        try:
            version = struct.unpack('<I', dest_bytes[0:4])[0]
            num_entries = struct.unpack('<I', dest_bytes[4:8])[0]
            
            offset = 32
            while offset < len(dest_bytes):
                # Ensure we have enough bytes for an entry header
                # Version 1 entries are at least 114 bytes, Version 3 are at least 128 bytes
                base_len = 128 if version >= 3 else 114
                if offset + base_len > len(dest_bytes):
                    break
                
                entry_bytes = dest_bytes[offset:offset+base_len]
                last_mod_raw = struct.unpack('<Q', entry_bytes[72:80])[0]
                last_mod = filetime_to_datetime(last_mod_raw)
                pin_status = struct.unpack('<I', entry_bytes[80:84])[0]
                
                entry_id = struct.unpack('<I', entry_bytes[104:108])[0]
                
                if version >= 3:
                    # Version 3 details
                    access_count = struct.unpack('<I', entry_bytes[120:124])[0]
                    path_len = struct.unpack('<H', entry_bytes[126:128])[0]
                else:
                    # Version 1 details
                    access_count = struct.unpack('<I', entry_bytes[108:112])[0]
                    path_len = struct.unpack('<H', entry_bytes[112:114])[0]
                
                path_start = offset + base_len
                path_end = path_start + path_len * 2
                if path_end > len(dest_bytes):
                    break
                
                path = dest_bytes[path_start:path_end].decode('utf-16-le', errors='ignore').split('\x00')[0]
                
                self.dest_list_entries.append({
                    'entry_id': entry_id,
                    'last_mod': last_mod,
                    'pin_status': pin_status,
                    'access_count': access_count,
                    'path': path
                })
                
                offset = path_end
        except Exception:
            pass
