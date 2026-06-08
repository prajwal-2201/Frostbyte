import os
from datetime import datetime, timezone

class EventCorrelator:
    """Correlates Windows forensic events across multiple sources (Prefetch, LNK, Registry, Amcache, Shimcache)."""
    def __init__(self):
        self.raw_events = []
        self.timeline = []
        self.program_profiles = {}
        self.anomalies = []
        self.active_logons = set()

    def add_prefetch_data(self, pf_results, source_file=""):
        """Ingest parsed Prefetch file results."""
        exe_name = pf_results.get('executable_name')
        run_count = pf_results.get('run_count', 0)
        times = pf_results.get('last_run_times', [])
        loaded_files = pf_results.get('loaded_files', [])
        pf_hash = pf_results.get('hash', '')

        # Add each run time as an event
        for i, dt in enumerate(times):
            # The first time in the array is the most recent
            action_type = "Execution (Prefetch - Last Run)" if i == 0 else f"Execution (Prefetch - Historic Run {i+1})"
            self.raw_events.append({
                'timestamp': dt,
                'source': 'Prefetch',
                'name': exe_name,
                'path': f"C:\\Windows\\Prefetch\\{exe_name} (Estimated target path: {pf_results.get('loaded_files', [exe_name])[0] if loaded_files else exe_name})",
                'action': action_type,
                'details': f"Run Count: {run_count}, Prefetch Hash: {pf_hash}, Loaded Files Count: {len(loaded_files)}",
                'raw_source_file': source_file
            })

        # Update program profile
        if exe_name:
            norm_name = exe_name.lower()
            profile = self.program_profiles.setdefault(norm_name, self._empty_profile(exe_name))
            profile['prefetch_run_count'] = max(profile['prefetch_run_count'], run_count)
            profile['prefetch_hash'] = pf_hash
            profile['prefetch_last_run'] = times[0] if times else None
            profile['prefetch_loaded_files'] = loaded_files
            profile['sources_present'].add('Prefetch')

    def add_lnk_data(self, lnk_results, source_file=""):
        """Ingest parsed LNK file results."""
        target_path = lnk_results.get('target_path')
        name = os.path.basename(target_path) if target_path else os.path.basename(source_file)
        
        # We have three timestamps from LNK: Creation, Access, Modification
        times = [
            ('creation_time', 'LNK Creation Time (Target File Instantiated)'),
            ('access_time', 'LNK Access Time (Link File Accessed)'),
            ('modification_time', 'LNK Modification Time (Link Target/Attributes Updated)')
        ]
        
        for key, action in times:
            dt = lnk_results.get(key)
            if dt:
                self.raw_events.append({
                    'timestamp': dt,
                    'source': 'LNK File',
                    'name': name,
                    'path': target_path or source_file,
                    'action': action,
                    'details': f"Size: {lnk_results.get('target_file_size')} bytes, Volume Serial: {lnk_results.get('volume_serial')}, Machine ID: {lnk_results.get('machine_id')}",
                    'raw_source_file': source_file
                })

        # Update profile
        if target_path:
            norm_name = os.path.basename(target_path).lower()
            profile = self.program_profiles.setdefault(norm_name, self._empty_profile(norm_name))
            profile['paths'].add(target_path)
            profile['lnk_creation_time'] = lnk_results.get('creation_time')
            profile['lnk_modification_time'] = lnk_results.get('modification_time')
            profile['file_size'] = lnk_results.get('target_file_size', 0)
            profile['sources_present'].add('LNK File')

    def add_jumplist_data(self, jl_results):
        """Ingest parsed Jump List results (which contain nested LNK files)."""
        for lnk in jl_results:
            source_file = lnk.get('jumplist_source', '')
            stream = lnk.get('jumplist_stream', 'Custom')
            target_path = lnk.get('target_path')
            name = os.path.basename(target_path) if target_path else os.path.basename(source_file)

            # Ingest events similarly to LNK, with a distinct action
            times = [
                ('creation_time', f'JumpList Stream LNK Creation (Stream {stream})'),
                ('access_time', f'JumpList Stream LNK Access (Stream {stream})'),
                ('modification_time', f'JumpList Stream LNK Modification (Stream {stream})')
            ]
            for key, action in times:
                dt = lnk.get(key)
                if dt:
                    self.raw_events.append({
                        'timestamp': dt,
                        'source': 'Jump List',
                        'name': name,
                        'path': target_path or source_file,
                        'action': action,
                        'details': f"Source: {os.path.basename(source_file)}, Stream: {stream}, Volume Serial: {lnk.get('volume_serial')}",
                        'raw_source_file': source_file
                    })

            # Update profile
            if target_path:
                norm_name = os.path.basename(target_path).lower()
                profile = self.program_profiles.setdefault(norm_name, self._empty_profile(norm_name))
                profile['paths'].add(target_path)
                profile['sources_present'].add('Jump List')

    def add_shimcache_data(self, shim_results, source_hive="SYSTEM"):
        """Ingest parsed Shimcache (AppCompatCache) entries."""
        for entry in shim_results:
            path = entry.get('path')
            dt = entry.get('last_modified')
            name = os.path.basename(path) if path else "Unknown"

            if dt:
                self.raw_events.append({
                    'timestamp': dt,
                    'source': 'Shimcache',
                    'name': name,
                    'path': path,
                    'action': 'Shimcache Record Last Modified (Executable File modification)',
                    'details': f"Entry parsed from {source_hive} Registry Hive AppCompatCache",
                    'raw_source_file': source_hive
                })

            if path:
                norm_name = name.lower()
                profile = self.program_profiles.setdefault(norm_name, self._empty_profile(name))
                profile['paths'].add(path)
                profile['shimcache_last_modified'] = dt
                profile['sources_present'].add('Shimcache')

    def add_amcache_data(self, am_results, source_hive="Amcache.hve"):
        """Ingest parsed Amcache results."""
        for app in am_results:
            path = app.get('path')
            name = app.get('name') or (os.path.basename(path) if path else app.get('key_name'))
            sha1 = app.get('sha1')
            publisher = app.get('publisher')
            last_written = app.get('last_written')
            link_date = app.get('link_date')

            # Registry key last_written is the first-seen/installation time
            if last_written:
                self.raw_events.append({
                    'timestamp': last_written,
                    'source': 'Amcache',
                    'name': name,
                    'path': path or f"Unknown path (SHA1: {sha1})",
                    'action': 'Amcache Entry Registry Key Updated (First Executed/Installed)',
                    'details': f"Publisher: {publisher or 'Unknown'}, SHA1: {sha1 or 'Unknown'}, Executable Size: {app.get('size')} bytes",
                    'raw_source_file': source_hive
                })

            # Link date (compile time)
            if link_date:
                self.raw_events.append({
                    'timestamp': link_date,
                    'source': 'Amcache',
                    'name': name,
                    'path': path or f"Unknown path (SHA1: {sha1})",
                    'action': 'Amcache Executable Compile/Link Date',
                    'details': f"Publisher: {publisher or 'Unknown'}, SHA1: {sha1 or 'Unknown'}",
                    'raw_source_file': source_hive
                })

            if name:
                norm_name = name.lower()
                profile = self.program_profiles.setdefault(norm_name, self._empty_profile(name))
                if path:
                    profile['paths'].add(path)
                profile['amcache_last_written'] = last_written
                profile['amcache_publisher'] = publisher or profile['amcache_publisher']
                profile['amcache_sha1'] = sha1 or profile['amcache_sha1']
                profile['file_size'] = app.get('size') or profile['file_size']
                profile['sources_present'].add('Amcache')

    def add_userassist_data(self, name, path, run_count, last_run_dt, source_hive="NTUSER.DAT"):
        """Ingest UserAssist execution records from NTUSER.DAT."""
        if last_run_dt:
            self.raw_events.append({
                'timestamp': last_run_dt,
                'source': 'Registry (UserAssist)',
                'name': name,
                'path': path,
                'action': 'UserAssist Executable Execution (GUI Launch)',
                'details': f"Run Count: {run_count}, Source: {source_hive}",
                'raw_source_file': source_hive
            })

        norm_name = name.lower()
        profile = self.program_profiles.setdefault(norm_name, self._empty_profile(name))
        profile['paths'].add(path)
        profile['userassist_run_count'] = max(profile['userassist_run_count'], run_count)
        profile['userassist_last_run'] = last_run_dt
        profile['sources_present'].add('UserAssist')

    def add_runmru_data(self, commands, order, last_written, source_hive="NTUSER.DAT"):
        """Ingest RunMRU command execution history entries."""
        for i, cmd_info in enumerate(commands):
            cmd = cmd_info['cmd']
            name = cmd_info['name']
            
            # Estimate execution order based on MRUList
            order_idx = order.find(name) if order else -1
            time_estimate = last_written if order_idx == 0 else None
            
            details = f"Typed command: '{cmd}', Order code: {name}"
            if order_idx != -1:
                details += f" (MRU List index: {order_idx})"
                
            self.raw_events.append({
                'timestamp': time_estimate or last_written,
                'source': 'Registry (RunMRU)',
                'name': os.path.basename(cmd) if '\\' in cmd else cmd,
                'path': cmd,
                'action': 'Command Entered in Run Dialog',
                'details': details,
                'raw_source_file': source_hive
            })
            
            norm_name = (os.path.basename(cmd) if '\\' in cmd else cmd).lower()
            profile = self.program_profiles.setdefault(norm_name, self._empty_profile(norm_name))
            profile['paths'].add(cmd)
            profile['sources_present'].add('RunMRU')

    def add_typedpaths_data(self, paths, last_written, source_hive="NTUSER.DAT"):
        """Ingest TypedPaths address bar entry paths."""
        for i, p in enumerate(paths):
            self.raw_events.append({
                'timestamp': last_written,
                'source': 'Registry (TypedPaths)',
                'name': os.path.basename(p) if '\\' in p else p,
                'path': p,
                'action': 'Directory Path Typed in Explorer Address Bar',
                'details': f"Typed path string: '{p}'",
                'raw_source_file': source_hive
            })
            
            norm_name = (os.path.basename(p) if '\\' in p else p).lower()
            if norm_name.endswith('.exe'):
                profile = self.program_profiles.setdefault(norm_name, self._empty_profile(norm_name))
                profile['paths'].add(p)
                profile['sources_present'].add('TypedPaths')

    def add_shellbag_data(self, folder_name, path, timestamp, source_hive="NTUSER.DAT"):
        """Ingest Shellbags folder browsing actions."""
        self.raw_events.append({
            'timestamp': timestamp,
            'source': 'Registry (Shellbags)',
            'name': folder_name,
            'path': path,
            'action': 'Folder Browsed in Windows Explorer',
            'details': f"Reconstructed Folder path: '{path}'",
            'raw_source_file': source_hive
        })

    def add_evtx_data(self, records, source_file=""):
        """Ingest parsed Event Log (.evtx) records."""
        channel_name = os.path.basename(source_file).replace('.evtx', '')
        for rec in records:
            ev_id = rec.get('event_id', 0)
            dt = rec.get('timestamp')
            comp = rec.get('computer', 'Unknown')
            prov = rec.get('provider', 'Unknown')
            props = rec.get('properties', {})
            raw_strs = rec.get('raw_xml_strings', [])

            action = f"Log Event (ID: {ev_id})"
            name = f"Event ID: {ev_id}"
            path = f"Provider: {prov}"
            details = f"Computer: {comp}, Log Channel: {channel_name}"

            # Profile specific events for advanced timeline correlation
            if ev_id == 4688: # Process Creation
                proc_name = props.get('NewProcessName') or (raw_strs[5] if len(raw_strs) > 5 else "Unknown")
                cmd_line = props.get('CommandLine') or (raw_strs[8] if len(raw_strs) > 8 else "N/A")
                user = props.get('SubjectUserName') or (raw_strs[1] if len(raw_strs) > 1 else "Unknown")
                
                name = os.path.basename(proc_name)
                path = proc_name
                action = "Process Spawn (Event 4688)"
                details = f"Command Line: '{cmd_line}', Running User: {user}"
                
                norm_name = name.lower()
                profile = self.program_profiles.setdefault(norm_name, self._empty_profile(name))
                profile['paths'].add(proc_name)
                profile['sources_present'].add('Event Logs')
            elif ev_id == 4624: # Successful Logon
                user = props.get('TargetUserName') or (raw_strs[5] if len(raw_strs) > 5 else "Unknown")
                logon_type = props.get('LogonType') or (raw_strs[8] if len(raw_strs) > 8 else "N/A")
                ip = props.get('IpAddress') or (raw_strs[18] if len(raw_strs) > 18 else "N/A")
                
                name = f"User Logon: {user}"
                action = "Successful Interactive Logon (Event 4624)"
                details = f"Username: {user}, Logon Type: {logon_type}, Source IP Address: {ip}"
                self.active_logons.add(user)
            elif ev_id == 4104: # PowerShell Script Block Logging
                script_text = props.get('ScriptBlockText') or (raw_strs[2] if len(raw_strs) > 2 else "N/A")
                name = "PowerShell Script Block"
                action = "PowerShell Execution (Event 4104)"
                details = f"Script Excerpt: '{script_text[:120]}...'"
                if len(script_text) > 120:
                    details += f" (Total length: {len(script_text)} chars)"
            elif ev_id in (1102, 104): # Log Cleared
                user = props.get('SubjectUserName') or (raw_strs[1] if len(raw_strs) > 1 else "System/Unknown")
                name = "Security Log Cleared"
                action = "Audit Log Cleared (Event 1102/104)"
                details = f"Event Log was cleared by user: {user}"

            self.raw_events.append({
                'timestamp': dt,
                'source': f"Event Log ({channel_name})",
                'name': name,
                'path': path,
                'action': action,
                'details': details,
                'raw_source_file': source_file,
                'event_id': ev_id,
                'properties': props
            })

    def correlate(self):
        """Align all events chronologically, perform cross-artifact profiling, and detect anomalies."""
        # 1. Sort timeline chronologically (earliest first)
        self.timeline = sorted(self.raw_events, key=lambda x: x['timestamp'] or datetime.min.replace(tzinfo=timezone.utc))

        # 2. Finalize Program Profiles
        for name, profile in list(self.program_profiles.items()):
            # Calculate Evidence Confidence Score (number of distinct forensic sources confirming this file)
            profile['evidence_score'] = len(profile['sources_present'])
            
            # Combine paths list
            profile['paths'] = list(profile['paths'])

            # Determine best target path
            if not profile['best_path']:
                system_paths = [p for p in profile['paths'] if ':' in p or '\\' in p]
                if system_paths:
                    profile['best_path'] = system_paths[0]
                else:
                    profile['best_path'] = profile['name']

        # 3. Detect Forensic Anomalies
        self._detect_anomalies()

    def _detect_anomalies(self):
        """Identify suspicious patterns like execution from Temp, masquerading filenames, or execution mismatch."""
        system_binaries = {
            'svchost.exe', 'lsass.exe', 'explorer.exe', 'services.exe', 'wininit.exe', 
            'csrss.exe', 'smss.exe', 'winlogon.exe', 'cmd.exe', 'powershell.exe'
        }

        # Track log clears and malicious powershell in timeline events
        for ev in self.timeline:
            ev_id = ev.get('event_id', 0)
            if ev_id in (1102, 104):
                self.anomalies.append({
                    'program': 'Event Log Service',
                    'category': 'Forensic Log Clearance',
                    'severity': 'Critical',
                    'description': f"Security audit log was cleared at {ev['timestamp']} UTC. Action indicates deliberate anti-forensics activity.",
                    'evidence_score': 1
                })
            elif ev_id == 4104:
                props = ev.get('properties', {})
                script_text = (props.get('ScriptBlockText') or ev.get('details', '')).lower()
                suspicious_terms = ['bypass', 'iex', 'downloadstring', 'encodedcommand', 'invoke-expression', 'wscript.shell']
                triggered = [term for term in suspicious_terms if term in script_text]
                if triggered:
                    self.anomalies.append({
                        'program': 'PowerShell',
                        'category': 'Suspicious Script Execution',
                        'severity': 'High',
                        'description': f"PowerShell execution block flagged for signature matches: {triggered}. Content: '{ev['details'][:100]}...'",
                        'evidence_score': 1
                    })

        for norm_name, profile in self.program_profiles.items():
            best_path = profile['best_path'].lower()
            name = profile['name']

            # Anomaly 1: Running from Temp directory
            if any(term in best_path for term in ['\\temp\\', '\\users\\', '\\appdata\\local\\temp\\']):
                if not profile['amcache_publisher']:
                    self.anomalies.append({
                        'program': name,
                        'category': 'Suspicious Execution Directory',
                        'severity': 'High' if name.lower() in system_binaries else 'Medium',
                        'description': f"Executable ran from a user profile or temporary folder: '{profile['best_path']}'",
                        'evidence_score': profile['evidence_score']
                    })

            # Anomaly 2: System binary masquerading in non-system directory
            if name.lower() in system_binaries:
                if not any(term in best_path for term in ['c:\\windows\\system32', 'c:\\windows\\syswow64', 'c:\\windows\\winsxs']):
                    if name.lower() == 'explorer.exe' and 'c:\\windows' in best_path:
                        continue
                    self.anomalies.append({
                        'program': name,
                        'category': 'System Binary Masquerading',
                        'severity': 'Critical',
                        'description': f"Standard Windows system binary '{name}' was located in a non-standard path: '{profile['best_path']}'",
                        'evidence_score': profile['evidence_score']
                    })

            # Anomaly 3: High run count but no Amcache registration
            if profile['prefetch_run_count'] > 5 and 'Amcache' not in profile['sources_present']:
                self.anomalies.append({
                    'program': name,
                    'category': 'Volatile Execution / Missing Inventory',
                    'severity': 'Low',
                    'description': f"Executable was run {profile['prefetch_run_count']} times according to Prefetch, but is missing from Amcache Application Inventory.",
                    'evidence_score': profile['evidence_score']
                })

            # Anomaly 4: Timestomping Check (Creation Time > Modification Time in LNK)
            if profile['lnk_creation_time'] and profile['lnk_modification_time']:
                if profile['lnk_creation_time'] > profile['lnk_modification_time']:
                    self.anomalies.append({
                        'program': name,
                        'category': 'File Timestomping Detected',
                        'severity': 'Critical',
                        'description': f"Target link item '{name}' indicates timestomping: LNK Creation date ({profile['lnk_creation_time']}) is newer than its Last Modified date ({profile['lnk_modification_time']}).",
                        'evidence_score': profile['evidence_score']
                    })

    def _empty_profile(self, name):
        return {
            'name': name,
            'best_path': '',
            'paths': set(),
            'prefetch_run_count': 0,
            'prefetch_hash': '',
            'prefetch_last_run': None,
            'prefetch_loaded_files': [],
            'lnk_creation_time': None,
            'lnk_modification_time': None,
            'shimcache_last_modified': None,
            'amcache_last_written': None,
            'amcache_publisher': '',
            'amcache_sha1': '',
            'userassist_run_count': 0,
            'userassist_last_run': None,
            'file_size': 0,
            'sources_present': set(),
            'evidence_score': 0
        }
