import json, importlib.util
spec = importlib.util.spec_from_file_location("srv", "server.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(json.dumps(m.open_case_and_enrich("Suspicious C2", "auto", "185.220.101.1", "ip"), indent=2, default=str))
