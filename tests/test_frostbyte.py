import os
import unittest
import struct
from datetime import datetime, timezone
from frostbyte.core.registry import RegistryHive
from frostbyte.core.lnk import LnkParser
from frostbyte.core.prefetch import PrefetchParser
from frostbyte.core.shimcache import ShimcacheDecoder
from frostbyte.core.amcache import AmcacheAnalyzer
from frostbyte.core.evtx import EvtxParser
from frostbyte.core.jumplist import JumplistParser
from frostbyte.correlator import EventCorrelator

class TestFrostbyte(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock_root = "tests/mock_root"
        cls.lnk_path = os.path.join(cls.mock_root, "Users", "ForensicAnalyst", "AppData", "Roaming", "Microsoft", "Windows", "Recent", "CommandPrompt.lnk")
        cls.pf_path = os.path.join(cls.mock_root, "Windows", "Prefetch", "CMD.EXE-1A2B3C4D.pf")
        cls.system_path = os.path.join(cls.mock_root, "Windows", "System32", "config", "SYSTEM")
        cls.amcache_path = os.path.join(cls.mock_root, "Windows", "appcompat", "Programs", "Amcache.hve")
        cls.ntuser_path = os.path.join(cls.mock_root, "Users", "ForensicAnalyst", "NTUSER.DAT")
        cls.evtx_path = os.path.join(cls.mock_root, "Windows", "System32", "winevt", "Logs", "Security.evtx")
        cls.jumplist_path = os.path.join(cls.mock_root, "Users", "ForensicAnalyst", "AppData", "Roaming", "Microsoft", "Windows", "Recent", "AutomaticDestinations", "f01b2c3d4e5f6a7b.automaticDestinations-ms")

    def test_registry_hive_parser(self):
        """Test low-level REGF registry hive parsing."""
        self.assertTrue(os.path.exists(self.system_path))
        hive = RegistryHive(self.system_path)
        hive.parse()
        
        # Verify root key
        root = hive.root_key
        self.assertIsNotNone(root)
        self.assertEqual(root.name.lower(), "root")
        
        # Verify nested subkey resolution
        sm_key = hive.find_key(r'Root\ControlSet001\Control\Session Manager')
        self.assertIsNotNone(sm_key)
        self.assertEqual(sm_key.name, "Session Manager")

    def test_lnk_parser(self):
        """Test LNK binary structure parsing."""
        self.assertTrue(os.path.exists(self.lnk_path))
        parser = LnkParser(self.lnk_path)
        data = parser.parse()
        
        self.assertEqual(data['local_base_path'], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(data['volume_serial'], "94C0FFEE")
        self.assertEqual(data['target_file_size'], 280000)
        self.assertIsInstance(data['creation_time'], datetime)

    def test_prefetch_parser(self):
        """Test Prefetch SCCA structure parsing."""
        self.assertTrue(os.path.exists(self.pf_path))
        parser = PrefetchParser(self.pf_path)
        data = parser.parse()
        
        self.assertEqual(data['executable_name'], "CMD.EXE")
        self.assertEqual(data['run_count'], 24)
        self.assertEqual(len(data['last_run_times']), 3)
        self.assertIn(r"\DEVICE\HARDDISKVOLUME1\WINDOWS\SYSTEM32\CMD.EXE", data['loaded_files'])

    def test_shimcache_decoder(self):
        """Test decoding and extracting entries from AppCompatCache."""
        hive = RegistryHive(self.system_path)
        hive.parse()
        sm_key = hive.find_key(r'Root\ControlSet001\Control\Session Manager')
        ac_key = hive.find_key('AppCompatCache', sm_key)
        vk = hive.get_value(ac_key, 'AppCompatCache')
        
        raw_bytes = hive.get_value_data(vk)
        decoder = ShimcacheDecoder(raw_bytes)
        entries = decoder.decode()
        
        self.assertEqual(len(entries), 3)
        paths = [e['path'] for e in entries]
        self.assertIn(r"C:\Windows\System32\cmd.exe", paths)
        self.assertIn(r"C:\Users\ForensicAnalyst\AppData\Local\Temp\malicious_payload.exe", paths)

    def test_amcache_analyzer(self):
        """Test Amcache application inventory parsing."""
        self.assertTrue(os.path.exists(self.amcache_path))
        analyzer = AmcacheAnalyzer(self.amcache_path)
        apps = analyzer.analyze()
        
        self.assertEqual(len(apps), 2)
        app_names = [a['name'] for a in apps]
        self.assertIn("cmd.exe", app_names)
        self.assertIn("malicious_payload.exe", app_names)

    def test_correlator_timeline(self):
        """Test event timeline correlation and anomaly detection."""
        correlator = EventCorrelator()
        
        # Ingest mock prefetch data
        p_pf = PrefetchParser(self.pf_path)
        correlator.add_prefetch_data(p_pf.parse(), self.pf_path)
        
        # Ingest mock LNK data
        p_lnk = LnkParser(self.lnk_path)
        correlator.add_lnk_data(p_lnk.parse(), self.lnk_path)
        
        # Ingest Amcache
        p_am = AmcacheAnalyzer(self.amcache_path)
        correlator.add_amcache_data(p_am.analyze(), self.amcache_path)
        
        correlator.correlate()
        
        # Check timeline sequence
        self.assertTrue(len(correlator.timeline) > 0)
        # Check profiles
        self.assertIn("cmd.exe", correlator.program_profiles)
        
        # Verify anomaly detection (malicious_payload running from temp + cmd.exe timestomping)
        self.assertEqual(len(correlator.anomalies), 2)
        anomalies_sorted = sorted(correlator.anomalies, key=lambda x: x['program'])
        self.assertEqual(anomalies_sorted[0]['program'].lower(), "cmd.exe")
        self.assertEqual(anomalies_sorted[0]['category'], "File Timestomping Detected")
        self.assertEqual(anomalies_sorted[1]['program'].lower(), "malicious_payload.exe")
        self.assertEqual(anomalies_sorted[1]['category'], "Suspicious Execution Directory")

    def test_evtx_parser(self):
        """Test native parsing of EVTX event logs."""
        self.assertTrue(os.path.exists(self.evtx_path))
        parser = EvtxParser(self.evtx_path)
        records = parser.parse()
        
        self.assertEqual(len(records), 4)
        event_ids = [r['event_id'] for r in records]
        self.assertIn(4624, event_ids)
        self.assertIn(4688, event_ids)
        self.assertIn(4104, event_ids)
        self.assertIn(1102, event_ids)

    def test_destlist_decoder(self):
        """Test Jump List DestList decoding."""
        self.assertTrue(os.path.exists(self.jumplist_path))
        parser = JumplistParser(self.jumplist_path)
        items = parser.parse()
        
        # Verify items are extracted from LNK streams inside Jump List
        self.assertTrue(len(items) > 0)
        
        # Verify access count is matched from DestList correlation
        cmd_item = [i for i in items if 'cmd.exe' in i['target_path'].lower()]
        self.assertTrue(len(cmd_item) > 0)
        self.assertEqual(cmd_item[0]['jumplist_access_count'], 15)

    def test_mru_typedpaths(self):
        """Test NTUSER registry TypedPaths, RunMRU, and Shellbags extraction."""
        self.assertTrue(os.path.exists(self.ntuser_path))
        hive = RegistryHive(self.ntuser_path)
        hive.parse()
        
        # Verify RunMRU parsing
        runmru_key = hive.find_key(r'Root\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU')
        self.assertIsNotNone(runmru_key)
        
        # Verify TypedPaths parsing
        typed_key = hive.find_key(r'Root\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths')
        self.assertIsNotNone(typed_key)
        
        # Verify Shellbags (BagMRU) parsing
        bagmru_key = hive.find_key(r'Root\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell\BagMRU')
        self.assertIsNotNone(bagmru_key)

if __name__ == "__main__":
    unittest.main()
