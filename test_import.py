import sys
import traceback

try:
    from security.self_healing.engine import SelfHealingEngine
    print("SelfHealingEngine imported successfully")
except Exception as e:
    traceback.print_exc()
