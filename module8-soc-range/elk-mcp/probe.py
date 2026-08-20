import json, sys, importlib.util
spec=importlib.util.spec_from_file_location("srv","server.py"); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
ioc = sys.argv[1] if len(sys.argv) > 1 else "185.220.101.1"
print(json.dumps(m.correlate_ioc.fn(ioc) if hasattr(m.correlate_ioc,"fn") else m.correlate_ioc(ioc), indent=2, default=str))
