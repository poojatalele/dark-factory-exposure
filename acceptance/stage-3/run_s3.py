import sys, test_s3, lib
sys.exit(1 if lib.run(test_s3, sys.argv[1] if len(sys.argv) > 1 else None) else 0)
