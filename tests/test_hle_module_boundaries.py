import unittest

from tools.classify_hle_module_boundaries import build_report


def identity_nid(name):
    # Stable synthetic NID oracle: the tests exercise evidence flow, while the
    # production scanner supplies PS3's SHA-1 NID function.
    return {"open": 0x11, "draw": 0x22, "helper": 0x33}.get(name, -1)


def fixture_inputs():
    imports = [
        {"module": "sys_fs", "num_funcs": 1, "nids": [0x11], "stub_addresses": [0x1000]},
        {"module": "cellGcmSys", "num_funcs": 1, "nids": [0x22], "stub_addresses": [0x2000]},
    ]
    ghidra = {"functions": [
        {"addr": "0x1000", "name": "FUN_1000", "structural_fingerprint": "same-shape", "callers": ["0x3000"]},
        {"addr": "0x2000", "name": "FUN_2000", "structural_fingerprint": "same-shape", "callers": ["0x3000"]},
    ]}
    code = {"ppu_functions": [
        {"address": "0x1000", "name": "FUN_1000", "callees": []},
        {"address": "0x2000", "name": "FUN_2000", "callees": []},
        {"address": "0x3000", "name": "FUN_3000", "callees": ["0x1000", "0x2000"]},
    ]}
    nid_lookup = {0x11: ("cellFs", "open"), 0x22: ("cellGcmSys", "draw")}
    source_definitions = {
        0x11: [{"name": "open", "path": "libs/filesystem/cellFs.c"}],
        0x22: [{"name": "draw", "path": "libs/hardware/cellGcmSys.c"}],
    }
    return imports, ghidra, code, nid_lookup, source_definitions


class HleModuleBoundaryTests(unittest.TestCase):
    def test_exact_import_evidence_beats_similar_shape_and_module_alias(self):
        args = fixture_inputs()
        report = build_report(*args, identity_nid)
        rows = {row["address"]: row for row in report["import_functions"]}
        self.assertEqual(rows["0x00001000"]["module"], "sys_fs")
        self.assertFalse(rows["0x00001000"]["nid_module_match"])
        self.assertEqual(rows["0x00001000"]["source_file"], "libs/filesystem/cellFs.c")
        self.assertEqual(rows["0x00002000"]["module"], "cellGcmSys")
        # Identical structural fingerprints must not merge or relabel modules.
        self.assertEqual(report["summary"]["import_library_count"], 2)
        self.assertEqual(report["summary"]["ghidra_import_stub_distinct_fingerprints"], 1)
        self.assertEqual(report["summary"]["fingerprints_shared_across_import_libraries"], 1)
        # Calls from a client prove dependencies, not ownership.
        usage = {row["module"]: row for row in report["direct_import_usage"]}
        self.assertEqual(usage["cellGcmSys"]["unique_direct_client_function_count"], 1)
        self.assertIn("API dependency only", usage["cellGcmSys"]["interpretation"])

    def test_unresolved_and_ambiguous_source_matches_abstain(self):
        imports, ghidra, code, nid_lookup, sources = fixture_inputs()
        sources[0x11] = [
            {"name": "open", "path": "libs/filesystem/cellFs.c"},
            {"name": "open", "path": "libs/misc/another.c"},
        ]
        nid_lookup.pop(0x22)
        sources.pop(0x22)
        report = build_report(imports, ghidra, code, nid_lookup, sources, identity_nid)
        rows = {row["address"]: row for row in report["import_functions"]}
        self.assertEqual(rows["0x00001000"]["module"], "sys_fs")
        self.assertIsNone(rows["0x00001000"].get("source_file"))
        self.assertEqual(rows["0x00001000"]["source_status"],
                         "ambiguous_multiple_exact_definitions")
        self.assertNotIn("name", rows["0x00002000"])
        self.assertIsNone(rows["0x00002000"].get("source_file"))

    def test_duplicate_stub_across_libraries_abstains_on_owner(self):
        imports, ghidra, code, nid_lookup, sources = fixture_inputs()
        imports.append({"module": "otherLib", "num_funcs": 1,
                        "nids": [0x33], "stub_addresses": [0x1000]})
        report = build_report(imports, ghidra, code, nid_lookup, sources, identity_nid)
        rows = [row for row in report["import_functions"] if row["address"] == "0x00001000"]
        self.assertTrue(all(row["module"] is None for row in rows))
        self.assertEqual(report["summary"]["ambiguous_stub_addresses"], 1)
        self.assertTrue(any("multiple import libraries" in row["error"] for row in report["errors"]))

    def test_import_table_owner_survives_missing_ghidra_start(self):
        imports, ghidra, code, nid_lookup, sources = fixture_inputs()
        ghidra["functions"] = [row for row in ghidra["functions"] if row["addr"] != "0x1000"]
        report = build_report(imports, ghidra, code, nid_lookup, sources, identity_nid)
        rows = {row["address"]: row for row in report["import_functions"]}
        self.assertEqual(rows["0x00001000"]["module"], "sys_fs")
        self.assertFalse(rows["0x00001000"]["ghidra_exact"])

if __name__ == "__main__":
    unittest.main()
