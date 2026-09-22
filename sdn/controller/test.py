import inspect
import sys
try:
    from os_ken.base import app_manager
    print("Source of run_apps:")
    print(inspect.getsource(app_manager.AppManager.run_apps))
except Exception as e:
    print(f"Error: {e}")
