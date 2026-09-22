"""
Launcher script for ZeroTrustController.
Programmatically loads and runs the OSKenApp.
"""

import sys
import logging
from pathlib import Path
from os_ken.base.app_manager import AppManager
from os_ken import cfg

def main():
    # Setup basic logging for the launcher
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s | %(name)-25s | %(levelname)-8s | %(message)s',
        stream=sys.stdout
    )
    logger = logging.getLogger("launcher")
    
    # Initialize the OS-Ken config to avoid missing argument errors internally
    cfg.CONF(project='os_ken', args=[])
    
    logger.info("Initializing OS-Ken AppManager...")
    app_mgr = AppManager.get_instance()
    
    # Load the ZeroTrustController module
    app_module = 'sdn.controller.controller'
    logger.info(f"Loading controller app: {app_module}")
    
    # OS-Ken run_apps handles create_contexts, instantiate_apps, and hub.joinall
    try:
        AppManager.run_apps([app_module])
    except KeyboardInterrupt:
        logger.info("Controller stopped by user (Ctrl+C).")
    except Exception as e:
        logger.error(f"Controller encountered an error: {e}")

if __name__ == '__main__':
    main()
