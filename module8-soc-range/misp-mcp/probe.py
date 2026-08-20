import json, sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "server.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
value = sys.argv[1] if len(sys.argv) > 1 else "185.220.101.1"
fn = m.check_ioc.fn if hasattr(m.check_ioc, "fn") else m.check_ioc
print(json.dumps(fn(value), indent=2, default=str))
