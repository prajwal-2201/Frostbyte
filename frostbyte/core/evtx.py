import struct
import os
from datetime import datetime, timezone
from frostbyte.core.registry import filetime_to_datetime

class EvtxParser:
    """A native pure-Python Windows Event Log (.evtx) file parser."""
    def __init__(self, filepath):
        self.filepath = filepath
        self.records = []

    def parse(self):
        if not os.path.exists(self.filepath):
            return []

        with open(self.filepath, 'rb') as f:
            header = f.read(4096)
            if len(header) < 4096 or header[0:8] != b'ElfFile\x00':
                return []

            # Read file dimensions
            file_size = os.path.getsize(self.filepath)
            offset = 4096 # Skip header, start of first chunk

            while offset + 65536 <= file_size:
                f.seek(offset)
                chunk_data = f.read(65536)
                if len(chunk_data) < 512 or chunk_data[0:8] != b'elfchnd\x00':
                    offset += 65536
                    continue

                self._parse_chunk(chunk_data, offset)
                offset += 65536

        return self.records

    def _read_name(self, chunk_data, offset):
        """Reads a null-terminated UTF-16LE name string from the chunk name table."""
        if offset <= 0 or offset >= len(chunk_data):
            return ""
        try:
            # Struct:
            # 0-4: Next offset
            # 4-6: Hash
            # 6-8: Length (in chars)
            char_len = struct.unpack('<H', chunk_data[offset+6:offset+8])[0]
            name_bytes = chunk_data[offset+8:offset+8+char_len*2]
            return name_bytes.decode('utf-16-le', errors='ignore').split('\x00')[0]
        except Exception:
            return ""

    def _parse_value(self, data, offset, val_type):
        """Parses a single binary XML value based on its type."""
        try:
            if val_type == 0x00: # Null
                return None, offset
            elif val_type == 0x01: # Unicode String
                if offset + 2 > len(data):
                    return None, offset
                length = struct.unpack('<H', data[offset:offset+2])[0]
                offset += 2
                val_bytes = data[offset:offset+length*2]
                val = val_bytes.decode('utf-16-le', errors='ignore')
                return val, offset + length*2
            elif val_type == 0x02: # Ansi String
                if offset + 2 > len(data):
                    return None, offset
                length = struct.unpack('<H', data[offset:offset+2])[0]
                offset += 2
                val_bytes = data[offset:offset+length]
                val = val_bytes.decode('ascii', errors='ignore')
                return val, offset + length
            elif val_type == 0x03: # Int8
                return struct.unpack('<b', data[offset:offset+1])[0], offset + 1
            elif val_type == 0x04: # UInt8
                return struct.unpack('<B', data[offset:offset+1])[0], offset + 1
            elif val_type == 0x05: # Int16
                return struct.unpack('<h', data[offset:offset+2])[0], offset + 2
            elif val_type == 0x06: # UInt16
                return struct.unpack('<H', data[offset:offset+2])[0], offset + 2
            elif val_type == 0x07: # Int32
                return struct.unpack('<i', data[offset:offset+4])[0], offset + 4
            elif val_type == 0x08: # UInt32
                return struct.unpack('<I', data[offset:offset+4])[0], offset + 4
            elif val_type == 0x09: # Int64
                return struct.unpack('<q', data[offset:offset+8])[0], offset + 8
            elif val_type == 0x0a: # UInt64
                return struct.unpack('<Q', data[offset:offset+8])[0], offset + 8
            elif val_type == 0x0d: # Float32
                return struct.unpack('<f', data[offset:offset+4])[0], offset + 4
            elif val_type == 0x0e: # Float64
                return struct.unpack('<d', data[offset:offset+8])[0], offset + 8
            elif val_type == 0x0f: # Bool
                return struct.unpack('<I', data[offset:offset+4])[0] != 0, offset + 4
            elif val_type == 0x11: # FileTime
                ft = struct.unpack('<Q', data[offset:offset+8])[0]
                return filetime_to_datetime(ft), offset + 8
            elif val_type == 0x13: # GUID
                guid_bytes = data[offset:offset+16]
                if len(guid_bytes) < 16:
                    return None, offset + 16
                # Format GUID: {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}
                g1, g2, g3 = struct.unpack('<IHH', guid_bytes[0:8])
                g4 = guid_bytes[8:10]
                g5 = guid_bytes[10:16]
                guid_str = f"{g1:08X}-{g2:04X}-{g3:04X}-{g4.hex().upper()}-{g5.hex().upper()}"
                return guid_str, offset + 16
            else:
                # Fallback for complex/unhandled types: read 4 bytes
                return data[offset:offset+4].hex(), offset + 4
        except Exception:
            return None, offset

    def _parse_chunk(self, chunk_data, chunk_file_offset):
        """Walks sequential records in the chunk and extracts event data."""
        # Chunk header info
        first_record_offset = 512
        offset = first_record_offset

        while offset < 65536:
            if offset + 24 > len(chunk_data):
                break

            magic = chunk_data[offset:offset+4]
            if magic != b'**\x00\x00':
                # Pad space or end of chunk records
                break

            try:
                record_size = struct.unpack('<I', chunk_data[offset+4:offset+8])[0]
                if record_size < 24 or offset + record_size > 65536:
                    break

                record_num = struct.unpack('<Q', chunk_data[offset+8:offset+16])[0]
                timestamp_raw = struct.unpack('<Q', chunk_data[offset+16:offset+24])[0]
                dt = filetime_to_datetime(timestamp_raw)

                # Slice record payload (excluding 24-byte header and 4-byte trailing copy of size)
                payload = chunk_data[offset+24:offset+record_size-4]
                
                # Parse record details
                event_info = self._decode_record_payload(payload, chunk_data)
                if event_info:
                    event_info['record_number'] = record_num
                    event_info['timestamp'] = dt or datetime.now(timezone.utc)
                    self.records.append(event_info)

                offset += record_size
            except Exception:
                # Resilient skip
                offset += 4

    def _decode_record_payload(self, payload, chunk_data):
        """Parses BinXml payload of a record and extracts EventID, Provider, Computer, and values."""
        if len(payload) < 4:
            return None

        # Verify BinXml wrapper token (0x0f)
        if payload[0] != 0x0f:
            return None

        # Structure event record details
        event_details = {
            'event_id': 0,
            'provider': 'Unknown',
            'computer': 'Unknown',
            'channel': 'Security',
            'properties': {},
            'raw_xml_strings': []
        }

        # We will parse the BinXml token sequence using a fast parser.
        # Since EVTX embeds dynamic template structures, we can reconstruct the values list
        # and search for strings or XML elements.
        
        # Let's extract values list from Template Instance (0x0c)
        template_idx = payload.find(b'\x0c')
        if template_idx == -1:
            template_idx = payload.find(b'\x0d')

        if template_idx != -1:
            try:
                # 0x0c / 0x0d token is followed by:
                # - align/flags: 1 byte
                # - template ID: 4 bytes
                # - template offset: 4 bytes
                # Let's check values list after template offset
                val_list_idx = template_idx + 10
                
                # Read Template Definition if we want to extract XML structure
                template_offset = struct.unpack('<I', payload[template_idx+6:template_idx+10])[0]
                
                # Retrieve the values count and value descriptors
                if val_list_idx + 4 <= len(payload):
                    num_values = struct.unpack('<I', payload[val_list_idx:val_list_idx+4])[0]
                    if num_values > 1000:
                        return
                    val_list_idx += 4
                    
                    # Read descriptor list: each descriptor has size (2 bytes) and type (2 bytes)
                    descriptors = []
                    for _ in range(num_values):
                        if val_list_idx + 4 <= len(payload):
                            val_size, val_type = struct.unpack('<HH', payload[val_list_idx:val_list_idx+4])
                            descriptors.append((val_size, val_type))
                            val_list_idx += 4
                    
                    # Read the actual values
                    values = []
                    for val_size, val_type in descriptors:
                        val, next_offset = self._parse_value(payload, val_list_idx, val_type)
                        values.append(val)
                        val_list_idx = next_offset

                    # Extract strings for mapping
                    str_values = [str(v) for v in values if v is not None]
                    event_details['raw_xml_strings'] = str_values

                    # Map values based on template offset parsing (let's traverse the template definition XML tokens!)
                    self._parse_template_definition(template_offset, chunk_data, event_details, values)
            except Exception:
                pass

        # Fallback: scan payload for raw strings if template parsing didn't find computer or event ID
        if event_details['event_id'] == 0:
            self._fallback_scan(payload, event_details)

        return event_details

    def _parse_template_definition(self, template_offset, chunk_data, event_details, values):
        """Parses the BinXml fragment inside a template definition to map values to element names."""
        if template_offset <= 0 or template_offset >= len(chunk_data):
            return

        try:
            # Header of Template Definition:
            # 0-4: next offset
            # 4-8: template ID
            # 8-12: definition size
            def_size = struct.unpack('<I', chunk_data[template_offset+8:template_offset+12])[0]
            fragment_offset = template_offset + 12
            fragment_data = chunk_data[fragment_offset:fragment_offset+def_size]
            
            # Simple state machine to traverse BinXml fragment
            idx = 0
            # Track element names
            element_stack = []
            current_attr_name = ""
            
            while idx < len(fragment_data):
                token = fragment_data[idx]
                idx += 1
                
                if token == 0x01: # Element Start
                    flags = fragment_data[idx]
                    idx += 3 # skip flags & length
                    name_ptr = struct.unpack('<I', fragment_data[idx:idx+4])[0]
                    idx += 4
                    name = self._read_name(chunk_data, name_ptr)
                    element_stack.append(name)
                elif token == 0x02: # Close Start Element
                    pass
                elif token == 0x03: # Element End
                    if element_stack:
                        element_stack.pop()
                elif token == 0x04: # Attribute Start
                    name_ptr = struct.unpack('<I', fragment_data[idx:idx+4])[0]
                    idx += 4
                    current_attr_name = self._read_name(chunk_data, name_ptr)
                elif token == 0x05: # Attribute End
                    current_attr_name = ""
                elif token in (0x05, 0x06): # Text Value or Attribute Value
                    # In Template BinXml, text value can be a Substitution Token (0x0d / 0x0e)
                    pass
                elif token in (0x0d, 0x0e): # Substitution Reference
                    sub_id = struct.unpack('<H', fragment_data[idx:idx+2])[0]
                    idx += 3 # Skip ID & type
                    
                    if sub_id < len(values):
                        val = values[sub_id]
                        curr_element = element_stack[-1] if element_stack else ""
                        
                        if curr_element == "EventID":
                            try:
                                event_details['event_id'] = int(val)
                            except Exception:
                                pass
                        elif curr_element == "Computer":
                            event_details['computer'] = str(val)
                        elif curr_element == "Provider" and current_attr_name == "Name":
                            event_details['provider'] = str(val)
                        elif curr_element == "Channel":
                            event_details['channel'] = str(val)
                        elif curr_element == "Data" and current_attr_name:
                            # E.g. <Data Name="TargetUserName">%6</Data>
                            event_details['properties'][current_attr_name] = val
                        elif curr_element == "Data" and not current_attr_name:
                            # Positional data values in EventData
                            event_details['properties'][f"Param_{sub_id}"] = val
                elif token == 0x41: # Inline String
                    length = struct.unpack('<H', fragment_data[idx:idx+2])[0]
                    idx += 2
                    val_str = fragment_data[idx:idx+length*2].decode('utf-16-le', errors='ignore')
                    idx += length*2
                    curr_element = element_stack[-1] if element_stack else ""
                    if curr_element == "EventID":
                        try:
                            event_details['event_id'] = int(val_str)
                        except Exception:
                            pass
                    elif curr_element == "Computer":
                        event_details['computer'] = val_str
                    elif curr_element == "Provider" and current_attr_name == "Name":
                        event_details['provider'] = val_str
        except Exception:
            pass

    def _fallback_scan(self, payload, event_details):
        """Scans payload for Unicode strings to extract metadata when parsing fails."""
        # 1. Search for EventID
        idx_ev = payload.find("EventID".encode('utf-16-le'))
        if idx_ev != -1:
            val_start = idx_ev + 16
            val_bytes = b''
            for i in range(val_start, len(payload) - 1, 2):
                char_bytes = payload[i:i+2]
                if char_bytes == b'\x00\x00' or char_bytes == b'':
                    break
                val_bytes += char_bytes
            if val_bytes:
                try:
                    event_details['event_id'] = int(val_bytes.decode('utf-16-le', errors='ignore'))
                except ValueError:
                    pass

        # 2. Search for Computer
        idx_comp = payload.find("Computer".encode('utf-16-le'))
        if idx_comp != -1:
            val_start = idx_comp + 18
            val_bytes = b''
            for i in range(val_start, len(payload) - 1, 2):
                char_bytes = payload[i:i+2]
                if char_bytes == b'\x00\x00' or char_bytes == b'':
                    break
                val_bytes += char_bytes
            if val_bytes:
                event_details['computer'] = val_bytes.decode('utf-16-le', errors='ignore')

        # 3. Search for Provider
        idx_prov = payload.find("Provider".encode('utf-16-le'))
        if idx_prov != -1:
            val_start = idx_prov + 18
            val_bytes = b''
            for i in range(val_start, len(payload) - 1, 2):
                char_bytes = payload[i:i+2]
                if char_bytes == b'\x00\x00' or char_bytes == b'':
                    break
                val_bytes += char_bytes
            if val_bytes:
                event_details['provider'] = val_bytes.decode('utf-16-le', errors='ignore')
