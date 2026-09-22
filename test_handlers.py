import logging

def test_handlers(caplog):
    root = logging.getLogger()
    for h in root.handlers:
        print(f"Handler: {h}, Module: {h.__class__.__module__}")
