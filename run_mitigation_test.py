import sys
from os_ken.cmd import manager

def main():
    sys.argv.append("mitigation_test_app.py")
    manager.main()

if __name__ == "__main__":
    main()
