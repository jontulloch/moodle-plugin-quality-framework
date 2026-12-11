import tempfile
import unittest
from pathlib import Path
from entrypoint_pilot import scan

class InventoryScopeTests(unittest.TestCase):
    def test_directory_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";root.mkdir()
            (root/"index.php").write_text("<?php echo 'synthetic';")
            target=Path(d)/"outside";target.mkdir()
            (target/"other.php").write_text("<?php echo 'synthetic';")
            (root/"linked").symlink_to(target,target_is_directory=True)
            with self.assertRaises(ValueError):scan(root)
    def test_file_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";root.mkdir()
            target=Path(d)/"outside.php";target.write_text("<?php echo 'synthetic';")
            (root/"linked.php").symlink_to(target)
            with self.assertRaises(ValueError):scan(root)
