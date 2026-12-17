import sys, test_core, lib
sys.exit(1 if lib.run(test_core, sys.argv[1] if len(sys.argv) > 1 else None) else 0)
