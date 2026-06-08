import struct
from frostbyte.core.registry import RegistryHive, filetime_to_datetime

class AmcacheAnalyzer:
    """Analyzes the Amcache.hve Registry Hive, extracting application installation/execution metadata."""
    def __init__(self, hive_path):
        self.hive_path = hive_path
        self.hive = RegistryHive(hive_path)
        self.applications = []

    def analyze(self):
        try:
            self.hive.parse()
        except Exception as e:
            # Raise descriptive error
            raise ValueError(f"Failed to parse Amcache Registry hive: {e}")

        # Check Windows 10+ location: Root\InventoryApplicationFile
        inv_app_file_key = self.hive.find_key(r'Root\InventoryApplicationFile')
        if inv_app_file_key:
            self._analyze_win10(inv_app_file_key)
        else:
            # Check Windows 7/8 location: Root\File
            file_key = self.hive.find_key(r'Root\File')
            if file_key:
                self._analyze_win7(file_key)

        return self.applications

    def _analyze_win10(self, parent_key):
        """Parse Windows 10/11 InventoryApplicationFile entries."""
        for subkey in self.hive.get_subkeys(parent_key):
            app_data = {
                'key_name': subkey.name,
                'path': None,
                'name': None,
                'publisher': None,
                'sha1': None,
                'size': 0,
                'link_date': None,
                'last_written': filetime_to_datetime(subkey.last_written),
                'source': 'Amcache'
            }

            # LowerCaseLongPath contains the file path
            path_vk = self.hive.get_value(subkey, 'LowerCaseLongPath')
            if path_vk:
                app_data['path'] = self.hive.get_value_data(path_vk)

            # Name
            name_vk = self.hive.get_value(subkey, 'Name')
            if name_vk:
                app_data['name'] = self.hive.get_value_data(name_vk)

            # Publisher
            pub_vk = self.hive.get_value(subkey, 'Publisher')
            if pub_vk:
                app_data['publisher'] = self.hive.get_value_data(pub_vk)

            # Size
            size_vk = self.hive.get_value(subkey, 'Size')
            if size_vk:
                val = self.hive.get_value_data(size_vk)
                try:
                    app_data['size'] = int(val) if val is not None else 0
                except (ValueError, TypeError):
                    app_data['size'] = 0

            # SHA-1 Hash is usually stored in FileId
            fileid_vk = self.hive.get_value(subkey, 'FileId')
            if fileid_vk:
                fileid = self.hive.get_value_data(fileid_vk)
                if isinstance(fileid, str):
                    # Amcache FileId starts with 4 leading zeros e.g. "0000a1b2..."
                    if fileid.startswith('0000') and len(fileid) >= 44:
                        app_data['sha1'] = fileid[4:44].upper()
                    else:
                        app_data['sha1'] = fileid[:40].upper()

            # LinkDate (file link/compile timestamp)
            ld_vk = self.hive.get_value(subkey, 'LinkDate')
            if ld_vk:
                val = self.hive.get_value_data(ld_vk)
                if isinstance(val, int):
                    app_data['link_date'] = filetime_to_datetime(val)
                elif isinstance(val, str) and val.isdigit():
                    app_data['link_date'] = filetime_to_datetime(int(val))

            # Fill in name from path if missing
            if not app_data['name'] and app_data['path']:
                app_data['name'] = app_data['path'].split('\\')[-1]

            self.applications.append(app_data)

    def _analyze_win7(self, parent_key):
        """Parse Windows 7/8 Root\\File entries."""
        # Under Root\File there are volume GUID subkeys, and under those are file entries
        for vol_key in self.hive.get_subkeys(parent_key):
            for subkey in self.hive.get_subkeys(vol_key):
                app_data = {
                    'key_name': subkey.name,
                    'path': None,
                    'name': None,
                    'publisher': None,
                    'sha1': None,
                    'size': 0,
                    'link_date': None,
                    'last_written': filetime_to_datetime(subkey.last_written),
                    'source': 'Amcache'
                }

                # Value '101' is the full path
                path_vk = self.hive.get_value(subkey, '101')
                if path_vk:
                    app_data['path'] = self.hive.get_value_data(path_vk)

                # Value '15' or Key name is SHA-1
                sha_vk = self.hive.get_value(subkey, '15')
                if sha_vk:
                    sha = self.hive.get_value_data(sha_vk)
                    if isinstance(sha, str):
                        app_data['sha1'] = sha.upper()
                
                if not app_data['sha1'] and len(subkey.name) >= 40:
                    app_data['sha1'] = subkey.name.upper()

                # Value '11' is the file size
                size_vk = self.hive.get_value(subkey, '11')
                if size_vk:
                    val = self.hive.get_value_data(size_vk)
                    try:
                        app_data['size'] = int(val) if val is not None else 0
                    except (ValueError, TypeError):
                        app_data['size'] = 0

                # Value '17' is the last modification time
                lm_vk = self.hive.get_value(subkey, '17')
                if lm_vk:
                    val = self.hive.get_value_data(lm_vk)
                    if isinstance(val, int):
                        app_data['link_date'] = filetime_to_datetime(val)

                if not app_data['name'] and app_data['path']:
                    app_data['name'] = app_data['path'].split('\\')[-1]

                self.applications.append(app_data)
