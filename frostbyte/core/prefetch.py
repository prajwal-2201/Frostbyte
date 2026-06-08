import struct
import os
import sys
from datetime import datetime, timezone
from frostbyte.core.registry import filetime_to_datetime

class PrefetchParser:
    """Parses Windows Prefetch (.pf) files, supporting Windows 10/11 MAM compression using ntdll.dll."""
    def __init__(self, filepath_or_data):
        self.filepath_or_data = filepath_or_data
        self.data = None
        self.parsed_data = {}

    def decompress_mam(self, data):
        """Decompress Windows MAM compressed prefetch files using ntdll.dll via ctypes."""
        if len(data) < 8 or data[0:3] != b'MAM':
            return data # Already uncompressed or invalid signature

        decompressed_size = struct.unpack('<I', data[4:8])[0]
        compressed_payload = data[8:]
        compressed_size = len(compressed_payload)

        # On non-Windows platforms, we cannot call ntdll.dll
        if sys.platform != 'win32':
            raise OSError("Native MAM decompression requires Windows (ntdll.dll). Run on a Windows system.")

        import ctypes
        try:
            ntdll = ctypes.windll.ntdll
        except (AttributeError, ImportError):
            raise OSError("Unable to load ntdll.dll via ctypes.")

        # Define ctypes prototypes
        ntdll.RtlGetCompressionWorkSpaceSize.argtypes = [
            ctypes.c_ushort,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_ulong)
        ]
        ntdll.RtlGetCompressionWorkSpaceSize.restype = ctypes.c_uint

        ntdll.RtlDecompressBuffer.argtypes = [
            ctypes.c_ushort,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong)
        ]
        ntdll.RtlDecompressBuffer.restype = ctypes.c_uint

        try:
            ntdll.RtlDecompressBufferEx.argtypes = [
                ctypes.c_ushort,
                ctypes.c_void_p,
                ctypes.c_ulong,
                ctypes.c_void_p,
                ctypes.c_ulong,
                ctypes.POINTER(ctypes.c_ulong),
                ctypes.c_void_p
            ]
            ntdll.RtlDecompressBufferEx.restype = ctypes.c_uint
            has_decompress_ex = True
        except AttributeError:
            has_decompress_ex = False

        uncompressed_buf = ctypes.create_string_buffer(decompressed_size)
        final_size = ctypes.c_ulong(0)

        # 1. Try XPRESS LZ (0x0003) via RtlDecompressBuffer
        status = ntdll.RtlDecompressBuffer(
            0x0003,
            uncompressed_buf,
            decompressed_size,
            compressed_payload,
            compressed_size,
            ctypes.byref(final_size)
        )

        # 2. If it fails, try XPRESS HUFFMAN (0x0004) via RtlDecompressBufferEx
        if status != 0 and has_decompress_ex:
            work_size = ctypes.c_ulong(0)
            frag_size = ctypes.c_ulong(0)
            ws_status = ntdll.RtlGetCompressionWorkSpaceSize(0x0004, ctypes.byref(work_size), ctypes.byref(frag_size))
            if ws_status == 0:
                workspace = ctypes.create_string_buffer(work_size.value)
                status = ntdll.RtlDecompressBufferEx(
                    0x0004,
                    uncompressed_buf,
                    decompressed_size,
                    compressed_payload,
                    compressed_size,
                    ctypes.byref(final_size),
                    workspace
                )

        if status != 0:
            raise ValueError(f"RtlDecompressBuffer failed with status code {status}")

        return uncompressed_buf.raw[:final_size.value]

    def parse(self):
        if isinstance(self.filepath_or_data, str):
            with open(self.filepath_or_data, 'rb') as f:
                raw_data = f.read()
        else:
            raw_data = self.filepath_or_data

        if not raw_data:
            raise ValueError("Empty prefetch data")

        # Decompress if MAM
        self.data = self.decompress_mam(raw_data)

        if len(self.data) < 84:
            raise ValueError("Decompressed prefetch data too short")

        # Verify SCCA signature
        sig = self.data[4:8]
        if sig != b'SCCA':
            raise ValueError(f"Invalid prefetch SCCA signature: {sig}")

        version = struct.unpack('<I', self.data[0:4])[0]
        executable_name = self.data[16:76].decode('utf-16-le', errors='ignore').split('\x00')[0]
        hash_val = hex(struct.unpack('<I', self.data[76:80])[0])[2:].upper()

        self.parsed_data = {
            'version': version,
            'executable_name': executable_name,
            'hash': hash_val,
            'run_count': 0,
            'last_run_times': [],
            'loaded_files': [],
            'volumes': []
        }

        # Parse based on version offsets
        if version == 17: # Windows XP / 2003
            # File Info section starts at 84
            # Run count is at offset 120, last run time is at 128
            if len(self.data) >= 136:
                last_run = struct.unpack('<Q', self.data[120:128])[0]
                run_cnt = struct.unpack('<I', self.data[128:132])[0]
                self.parsed_data['run_count'] = run_cnt
                dt = filetime_to_datetime(last_run)
                if dt:
                    self.parsed_data['last_run_times'].append(dt)
            # File strings
            self._parse_strings_table(84, 100, 104)

        elif version == 23: # Windows Vista / 7
            # Run count is at offset 152, last run time is at 120 (only 1)
            if len(self.data) >= 156:
                last_run = struct.unpack('<Q', self.data[120:128])[0]
                run_cnt = struct.unpack('<I', self.data[152:156])[0]
                self.parsed_data['run_count'] = run_cnt
                dt = filetime_to_datetime(last_run)
                if dt:
                    self.parsed_data['last_run_times'].append(dt)
            self._parse_strings_table(84, 100, 104)
            self._parse_volumes_info()

        elif version in (26, 30): # Windows 8.1 (26) and Windows 10/11 (30)
            # Last run times: 8 timestamps starting at offset 128
            # Run count is at offset 208
            if len(self.data) >= 212:
                run_cnt = struct.unpack('<I', self.data[208:212])[0]
                self.parsed_data['run_count'] = run_cnt
                for i in range(8):
                    offset = 128 + (i * 8)
                    ft = struct.unpack('<Q', self.data[offset:offset+8])[0]
                    dt = filetime_to_datetime(ft)
                    if dt:
                        self.parsed_data['last_run_times'].append(dt)
            self._parse_strings_table(84, 100, 104)
            self._parse_volumes_info()

        return self.parsed_data

    def _parse_strings_table(self, file_info_offset, strings_offset_ptr, strings_size_ptr):
        """Parses the filename strings array referenced in the file info header."""
        try:
            strings_offset = struct.unpack('<I', self.data[strings_offset_ptr:strings_offset_ptr+4])[0]
            strings_size = struct.unpack('<I', self.data[strings_size_ptr:strings_size_ptr+4])[0]
            
            if strings_offset > 0 and strings_size > 0 and strings_offset + strings_size <= len(self.data):
                table_bytes = self.data[strings_offset:strings_offset+strings_size]
                # Table contains null-separated UTF-16LE strings
                decoded = table_bytes.decode('utf-16-le', errors='ignore')
                raw_strings = decoded.split('\x00')
                self.parsed_data['loaded_files'] = [s.strip() for s in raw_strings if s.strip()]
        except Exception:
            # Yield empty list if parsing strings fails
            self.parsed_data['loaded_files'] = []

    def _parse_volumes_info(self):
        """Extracts volume structures and directories strings from the volume information section."""
        try:
            vol_offset = struct.unpack('<I', self.data[108:112])[0]
            num_volumes = struct.unpack('<I', self.data[112:116])[0]
            vol_size = struct.unpack('<I', self.data[116:120])[0]

            if num_volumes == 0 or vol_offset == 0 or vol_offset + vol_size > len(self.data):
                return

            entry_size = vol_size // num_volumes

            for v in range(num_volumes):
                entry_offset = vol_offset + (v * entry_size)
                if entry_offset + 28 > len(self.data):
                    break

                dev_path_offset = struct.unpack('<I', self.data[entry_offset:entry_offset+4])[0]
                dev_path_len = struct.unpack('<I', self.data[entry_offset+4:entry_offset+8])[0]
                creation_time = struct.unpack('<Q', self.data[entry_offset+8:entry_offset+16])[0]
                serial_num = struct.unpack('<I', self.data[entry_offset+16:entry_offset+20])[0]
                dir_offset = struct.unpack('<I', self.data[entry_offset+20:entry_offset+24])[0]
                num_dirs = struct.unpack('<I', self.data[entry_offset+24:entry_offset+28])[0]

                # Resolve volume device path
                dev_path_start = entry_offset + dev_path_offset
                dev_path_end = dev_path_start + dev_path_len * 2
                dev_path = ""
                if dev_path_end <= len(self.data):
                    dev_path = self.data[dev_path_start:dev_path_end].decode('utf-16-le', errors='ignore')

                # Resolve directories list
                directories = []
                dir_start = entry_offset + dir_offset
                for _ in range(num_dirs):
                    if dir_start + 2 > len(self.data):
                        break
                    char_len = struct.unpack('<H', self.data[dir_start:dir_start+2])[0]
                    dir_start += 2
                    
                    dir_bytes_end = dir_start + char_len * 2
                    if dir_bytes_end <= len(self.data):
                        dir_str = self.data[dir_start:dir_bytes_end].decode('utf-16-le', errors='ignore')
                        directories.append(dir_str)
                    dir_start += char_len * 2 + 2 # Skip chars + null terminator

                self.parsed_data['volumes'].append({
                    'device_path': dev_path,
                    'serial_number': hex(serial_num)[2:].upper(),
                    'creation_time': filetime_to_datetime(creation_time),
                    'directories': directories
                })
        except Exception:
            pass
