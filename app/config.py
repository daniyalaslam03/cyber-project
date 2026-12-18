"""
Central configuration for the HSC project (F8)
==============================================
Runtime configuration shared by the HSC components.
Personal machine addresses are never stored as source-code defaults.

Environment overrides:
  HSC_HOME_IP - the monitored host IP. The host-only launcher sets this
                automatically from the selected VirtualBox adapter.
"""

import os

# Loopback is a safe neutral default. Live lab mode must set this to the
# selected host-only adapter address before importing the NIDS engine.
HOME_IP = os.environ.get("HSC_HOME_IP", "127.0.0.1")
