import sys, test_s2, lib
sys.exit(1 if lib.run(test_s2, sys.argv[1] if len(sys.argv) > 1 else None) else 0)
