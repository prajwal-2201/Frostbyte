import os
import sys
import argparse
from datetime import datetime, timezone
from frostbyte.core.registry import RegistryHive, filetime_to_datetime
from frostbyte.core.prefetch import PrefetchParser
from frostbyte.core.lnk import LnkParser
from frostbyte.core.jumplist import JumplistParser
from frostbyte.core.shimcache import ShimcacheDecoder
from frostbyte.core.amcache import AmcacheAnalyzer
from frostbyte.core.evtx import EvtxParser
from frostbyte.correlator import EventCorrelator
from frostbyte.reporter import ReportGenerator

def scan_folder(folder_path, extensions):
    """Recursively list all files in a folder matching certain extensions."""
    files = []
    if not os.path.isdir(folder_path):
        return []
    for root, _, filenames in os.walk(folder_path):
        for name in filenames:
            ext = os.path.splitext(name)[1].lower()
            if ext in extensions:
                files.append(os.path.join(root, name))
    return files

def parse_userassist(ntuser_path, correlator):
    """Scan NTUSER.DAT for UserAssist GUI execution entries."""
    if not os.path.exists(ntuser_path):
        return
    try:
        hive = RegistryHive(ntuser_path)
        hive.parse()
        # UserAssist entries are ROT13 encoded under:
        # Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist
        userassist_root = hive.find_key(r'Root\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist')
        if not userassist_root:
            return
            
        for guid_key in hive.get_subkeys(userassist_root):
            count_key = hive.find_key('Count', guid_key)
            if not count_key:
                continue
                
            for vk in hive.get_values(count_key):
                # Decode ROT13 value name
                raw_name = vk.name
                if raw_name == '(Default)':
                    continue
                    
                # ROT13 decoding
                decoded_name = ""
                for char in raw_name:
                    c = ord(char)
                    if 65 <= c <= 90:
                        decoded_name += chr((c - 52) % 26 + 65)
                    elif 97 <= c <= 122:
                        decoded_name += chr((c - 84) % 26 + 97)
                    else:
                        decoded_name += char
                
                # Retrieve execution data (binary)
                data = hive.get_value_data(vk)
                if data and isinstance(data, bytes) and len(data) >= 72:
                    # UserAssist structure varies. Usually:
                    # Run count: offset 4 (uint32)
                    # Last execution: offset 60 (uint8 FILETIME)
                    run_count = struct_unpack_safe('<I', data[4:8], 0)
                    ft = struct_unpack_safe('<Q', data[60:68], 0)
                    last_run = filetime_to_datetime(ft)
                    
                    exe_name = os.path.basename(decoded_name)
                    correlator.add_userassist_data(exe_name, decoded_name, run_count, last_run, os.path.basename(ntuser_path))
    except Exception as e:
        print(f"[-] Failed to parse UserAssist in {ntuser_path}: {e}")

def parse_runmru(ntuser_path, correlator):
    """Scan NTUSER.DAT for RunMRU typed command history entries."""
    if not os.path.exists(ntuser_path):
        return
    try:
        hive = RegistryHive(ntuser_path)
        hive.parse()
        runmru_root = hive.find_key(r'Root\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU')
        if not runmru_root:
            return
        
        mru_list_vk = hive.get_value(runmru_root, 'MRUList')
        mru_order = ""
        if mru_list_vk:
            mru_order = hive.get_value_data(mru_list_vk) or ""

        commands = []
        for vk in hive.get_values(runmru_root):
            if len(vk.name) == 1 and vk.name.isalpha():
                cmd = hive.get_value_data(vk)
                if cmd:
                    if isinstance(cmd, str):
                        cmd = cmd.split('\\')[0].split('\x00')[0].split('\x01')[0].strip()
                    commands.append({'name': vk.name, 'cmd': cmd})
        
        last_written = filetime_to_datetime(runmru_root.last_written)
        correlator.add_runmru_data(commands, mru_order, last_written, os.path.basename(ntuser_path))
    except Exception as e:
        print(f"[-] Failed to parse RunMRU in {ntuser_path}: {e}")

def parse_typedpaths(ntuser_path, correlator):
    """Scan NTUSER.DAT for TypedPaths history entries."""
    if not os.path.exists(ntuser_path):
        return
    try:
        hive = RegistryHive(ntuser_path)
        hive.parse()
        typed_root = hive.find_key(r'Root\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths')
        if not typed_root:
            return
        
        paths = []
        for vk in hive.get_values(typed_root):
            if vk.name.lower().startswith('url'):
                val_path = hive.get_value_data(vk)
                if val_path:
                    paths.append(val_path)
                    
        last_written = filetime_to_datetime(typed_root.last_written)
        correlator.add_typedpaths_data(paths, last_written, os.path.basename(ntuser_path))
    except Exception as e:
        print(f"[-] Failed to parse TypedPaths in {ntuser_path}: {e}")

def parse_shellbags(ntuser_path, correlator):
    """Scan NTUSER.DAT for Shellbags folder navigation history."""
    if not os.path.exists(ntuser_path):
        return
    try:
        hive = RegistryHive(ntuser_path)
        hive.parse()
        
        bagmru_root = hive.find_key(r'Root\Software\Microsoft\Windows\Shell\BagMRU')
        if not bagmru_root:
            return
            
        events = []
        
        def traverse(key, current_path):
            val_dict = {}
            for vk in hive.get_values(key):
                if vk.name.isdigit():
                    raw_data = hive.get_value_data(vk)
                    if raw_data and isinstance(raw_data, bytes) and len(raw_data) >= 14:
                        item_type = raw_data[2]
                        name = ""
                        if item_type == 0x1f:
                            name = "SystemFolder"
                        elif item_type in (0x31, 0x32):
                            short_name = raw_data[14:].split(b'\x00')[0].decode('ascii', errors='ignore')
                            long_name = None
                            beef_offset = raw_data.find(b'\x04\x00\xef\xbe')
                            if beef_offset != -1 and len(raw_data) >= beef_offset + 30:
                                try:
                                    u_bytes = raw_data[beef_offset+14:]
                                    u_name = u_bytes.split(b'\x00\x00')[0].decode('utf-16-le', errors='ignore')
                                    if u_name:
                                        long_name = u_name
                                except Exception:
                                    pass
                            name = long_name or short_name
                        
                        if name:
                            val_dict[vk.name] = name

            for subkey in hive.get_subkeys(key):
                if subkey.name.isdigit():
                    folder_name = val_dict.get(subkey.name, f"SubFolder_{subkey.name}")
                    full_path = (current_path + "\\" + folder_name) if current_path else folder_name
                    dt = filetime_to_datetime(subkey.last_written)
                    if dt:
                        events.append({
                            'timestamp': dt,
                            'folder_name': folder_name,
                            'path': full_path
                        })
                    traverse(subkey, full_path)
        
        traverse(bagmru_root, "")
        
        for ev in events:
            correlator.add_shellbag_data(ev['folder_name'], ev['path'], ev['timestamp'], os.path.basename(ntuser_path))
    except Exception as e:
        print(f"[-] Failed to parse Shellbags in {ntuser_path}: {e}")

def struct_unpack_safe(fmt, data, default=0):
    try:
        return struct.unpack(fmt, data)[0]
    except Exception:
        import struct
        try:
            return struct.unpack(fmt, data)[0]
        except Exception:
            return default

def main():
    parser = argparse.ArgumentParser(
        description="WAIF: Windows Artifact Investigation & Correlation Framework",
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    # Input options
    group = parser.add_argument_group("Artifact Inputs (Offline / Selective)")
    group.add_argument("-pf", "--prefetch", help="Path to a Prefetch (.pf) file or directory")
    group.add_argument("-lnk", "--lnk", help="Path to a LNK (.lnk) file or directory")
    group.add_argument("-jl", "--jumplist", help="Path to a Jump List file or directory")
    group.add_argument("-reg", "--registry", nargs="+", help="Path to Registry Hive files (e.g., SYSTEM NTUSER.DAT)")
    group.add_argument("-am", "--amcache", help="Path to Amcache.hve Registry hive")
    group.add_argument("-evtx", "--evtx", help="Path to a Windows Event Log (.evtx) file or directory")
    
    # Directory/System scan options
    group_sys = parser.add_argument_group("Automated Scanning (Live or Directory)")
    group_sys.add_argument("-d", "--dir", help="Path to a mounted system root directory (e.g. C:\\) or forensic folder")
    group_sys.add_argument("--live", action="store_true", help="Perform a quick scan of the live running Windows system")

    # Output options
    parser.add_argument("-o", "--output", default="frostbyte_report.html", help="Path to save the generated HTML report")
    
    args = parser.parse_args()

    correlator = EventCorrelator()

    # 1. Handle live scan
    if args.live:
        if sys.platform != 'win32':
            print("[-] Live scan requires Windows operating system.")
            sys.exit(1)
        print("[+] Starting live forensic scan...")
        args.dir = "C:\\"

    # 2. Handle directory scan (offline or live mapped)
    if args.dir:
        root_dir = args.dir
        print(f"[+] Scanning root folder structure: {root_dir}")
        
        # Prefetch
        pf_dir = os.path.join(root_dir, "Windows", "Prefetch")
        if os.path.isdir(pf_dir):
            print(f"[+] Found Prefetch folder: {pf_dir}")
            args.prefetch = pf_dir
            
        # Amcache
        am_path = os.path.join(root_dir, "Windows", "appcompat", "Programs", "Amcache.hve")
        if os.path.exists(am_path):
            print(f"[+] Found Amcache Registry hive: {am_path}")
            args.amcache = am_path
            
        # SYSTEM (for Shimcache)
        sys_path = os.path.join(root_dir, "Windows", "System32", "config", "SYSTEM")
        if os.path.exists(sys_path):
            print(f"[+] Found SYSTEM Registry hive: {sys_path}")
            if not args.registry:
                args.registry = []
            args.registry.append(sys_path)
            
        # Event Logs
        evtx_dir = os.path.join(root_dir, "Windows", "System32", "winevt", "Logs")
        if os.path.isdir(evtx_dir):
            print(f"[+] Found Event Logs folder: {evtx_dir}")
            args.evtx = evtx_dir
            
        # Scan user profiles for NTUSER.DAT, LNK, and JumpLists
        users_dir = os.path.join(root_dir, "Users")
        if os.path.isdir(users_dir):
            user_profiles = [os.path.join(users_dir, d) for d in os.listdir(users_dir) if os.path.isdir(os.path.join(users_dir, d))]
            for up in user_profiles:
                # Skip system profiles
                if os.path.basename(up).lower() in ('all users', 'default', 'default user', 'public'):
                    continue
                    
                # User NTUSER.DAT
                ntuser = os.path.join(up, "NTUSER.DAT")
                if os.path.exists(ntuser):
                    print(f"[+] Found NTUSER.DAT for profile {os.path.basename(up)}: {ntuser}")
                    if not args.registry:
                        args.registry = []
                    args.registry.append(ntuser)
                    
                # Recent files (LNKs)
                recent_dir = os.path.join(up, "AppData", "Roaming", "Microsoft", "Windows", "Recent")
                if os.path.isdir(recent_dir):
                    print(f"[+] Found Recent Items folder for profile {os.path.basename(up)}")
                    # Scan for LNKs
                    lnk_files = scan_folder(recent_dir, ['.lnk'])
                    for lnk_file in lnk_files:
                        try:
                            parser_lnk = LnkParser(lnk_file)
                            res = parser_lnk.parse()
                            correlator.add_lnk_data(res, lnk_file)
                        except Exception:
                            pass
                            
                    # Scan for Jump Lists
                    auto_dest = os.path.join(recent_dir, "AutomaticDestinations")
                    custom_dest = os.path.join(recent_dir, "CustomDestinations")
                    
                    for dest_dir in (auto_dest, custom_dest):
                        if os.path.isdir(dest_dir):
                            for name in os.listdir(dest_dir):
                                jl_path = os.path.join(dest_dir, name)
                                try:
                                    parser_jl = JumplistParser(jl_path)
                                    res = parser_jl.parse()
                                    if res:
                                        correlator.add_jumplist_data(res)
                                except Exception:
                                    pass

    # 3. Process Individual Inputs

    # Parse Prefetch
    if args.prefetch:
        if os.path.isdir(args.prefetch):
            pf_files = scan_folder(args.prefetch, ['.pf'])
            print(f"[+] Parsing {len(pf_files)} Prefetch files...")
            for pf in pf_files:
                try:
                    p = PrefetchParser(pf)
                    res = p.parse()
                    correlator.add_prefetch_data(res, pf)
                except Exception as e:
                    # Skip files requiring admin or failed decompression
                    pass
        elif os.path.isfile(args.prefetch):
            try:
                p = PrefetchParser(args.prefetch)
                res = p.parse()
                correlator.add_prefetch_data(res, args.prefetch)
            except Exception as e:
                print(f"[-] Failed to parse prefetch {args.prefetch}: {e}")

    # Parse LNK files
    if args.lnk and not args.dir: # Skip if already processed in profile scans
        if os.path.isdir(args.lnk):
            lnk_files = scan_folder(args.lnk, ['.lnk'])
            print(f"[+] Parsing {len(lnk_files)} LNK files...")
            for lnk in lnk_files:
                try:
                    p = LnkParser(lnk)
                    res = p.parse()
                    correlator.add_lnk_data(res, lnk)
                except Exception:
                    pass
        elif os.path.isfile(args.lnk):
            try:
                p = LnkParser(args.lnk)
                res = p.parse()
                correlator.add_lnk_data(res, args.lnk)
            except Exception as e:
                print(f"[-] Failed to parse LNK {args.lnk}: {e}")

    # Parse Jump Lists
    if args.jumplist and not args.dir: # Skip if already processed
        if os.path.isdir(args.jumplist):
            jl_files = os.listdir(args.jumplist)
            print(f"[+] Parsing {len(jl_files)} Jump Lists...")
            for jl in jl_files:
                jl_path = os.path.join(args.jumplist, jl)
                try:
                    p = JumplistParser(jl_path)
                    res = p.parse()
                    if res:
                        correlator.add_jumplist_data(res)
                except Exception:
                    pass
        elif os.path.isfile(args.jumplist):
            try:
                p = JumplistParser(args.jumplist)
                res = p.parse()
                if res:
                    correlator.add_jumplist_data(res)
            except Exception as e:
                print(f"[-] Failed to parse Jump List {args.jumplist}: {e}")

    # Parse Registry Hives
    if args.registry:
        for hive_path in args.registry:
            if not os.path.exists(hive_path):
                continue
            name = os.path.basename(hive_path).lower()
            if name == 'system':
                print(f"[+] Decoding Shimcache from Registry SYSTEM Hive: {hive_path}")
                try:
                    hive = RegistryHive(hive_path)
                    hive.parse()
                    # Find AppCompatCache under ControlSet001\Control\Session Manager\AppCompatCache
                    # or ControlSet002, or Select ControlSet...
                    # Let's search under key Session Manager
                    sm_key = hive.find_key(r'Root\ControlSet001\Control\Session Manager')
                    if not sm_key:
                        sm_key = hive.find_key(r'Root\CurrentControlSet\Control\Session Manager')
                    
                    if sm_key:
                        ac_key = hive.find_key('AppCompatCache', sm_key)
                        if ac_key:
                            vk = hive.get_value(ac_key, 'AppCompatCache')
                            if vk:
                                raw_bytes = hive.get_value_data(vk)
                                if raw_bytes:
                                    decoder = ShimcacheDecoder(raw_bytes)
                                    res = decoder.decode()
                                    correlator.add_shimcache_data(res, hive_path)
                except Exception as e:
                    print(f"[-] Failed to parse Shimcache in {hive_path}: {e}")
            elif name == 'ntuser.dat':
                print(f"[+] Decoding UserAssist from Registry NTUSER Hive: {hive_path}")
                parse_userassist(hive_path, correlator)
                print(f"[+] Decoding RunMRU from Registry NTUSER Hive: {hive_path}")
                parse_runmru(hive_path, correlator)
                print(f"[+] Decoding TypedPaths from Registry NTUSER Hive: {hive_path}")
                parse_typedpaths(hive_path, correlator)
                print(f"[+] Decoding Shellbags from Registry NTUSER Hive: {hive_path}")
                parse_shellbags(hive_path, correlator)

    # Parse Event Logs
    if args.evtx:
        if os.path.isdir(args.evtx):
            evtx_files = scan_folder(args.evtx, ['.evtx'])
            print(f"[+] Parsing {len(evtx_files)} Event Log files...")
            for evtx_path in evtx_files:
                try:
                    p = EvtxParser(evtx_path)
                    res = p.parse()
                    if res:
                        correlator.add_evtx_data(res, evtx_path)
                except Exception as e:
                    pass
        elif os.path.isfile(args.evtx):
            print(f"[+] Parsing Event Log: {args.evtx}")
            try:
                p = EvtxParser(args.evtx)
                res = p.parse()
                if res:
                    correlator.add_evtx_data(res, args.evtx)
            except Exception as e:
                print(f"[-] Failed to parse Event Log {args.evtx}: {e}")

    # Parse Amcache
    if args.amcache:
        print(f"[+] Analyzing Amcache Registry Hive: {args.amcache}")
        try:
            analyzer = AmcacheAnalyzer(args.amcache)
            res = analyzer.analyze()
            correlator.add_amcache_data(res, args.amcache)
        except Exception as e:
            print(f"[-] Failed to analyze Amcache: {e}")

    # 4. Correlate and Report
    print("[+] Running timeline correlation engine and anomaly detection...")
    correlator.correlate()
    
    print(f"[+] Generating interactive HTML report at: {args.output}")
    generator = ReportGenerator(correlator.timeline, correlator.program_profiles, correlator.anomalies)
    generator.generate(args.output)
    
    print(f"[+] Correlation analysis complete! Events found: {len(correlator.timeline)}. Unique binaries: {len(correlator.program_profiles)}. Anomalies: {len(correlator.anomalies)}.")

if __name__ == "__main__":
    import struct
    main()
