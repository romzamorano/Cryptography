"""
Integration tests - the scripts in examples/ keep working with the current code.
"""
import importlib.util
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load_example(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "examples", f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestExamples(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="vault-examples-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_example_session_end_to_end(self):
        example = load_example("example_session")
        lines = []
        summary = example.run(os.path.join(self.dir, "home"), iterations=1000, min_iterations=1000,
                              out=lines.append)
        with open(example.SAMPLE, "rb") as f:
            original = f.read()
        self.assertEqual(summary["received"], {"Bob": original, "Carol": original})
        self.assertEqual(summary["rejected"], {"tampered": "SignatureError", "replayed": "ReplayError",
                                               "wrong_sender": "SignatureError"})
        self.assertFalse(any("[FAIL]" in line for line in lines))

    def test_demo_script_imports(self):
        demo = load_example("demo")
        self.assertTrue(callable(demo.main))


if __name__ == "__main__":
    unittest.main()
