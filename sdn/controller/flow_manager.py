"""
Flow management functions for OpenFlow 1.3.
Provides reusable functions for installing and removing flows.
"""

import logging

logger = logging.getLogger(__name__)


class FlowManager:
    """
    Manages OpenFlow rules for a given switch datapath.
    """

    def __init__(self, datapath):
        self.datapath = datapath
        self.ofproto = datapath.ofproto
        self.parser = datapath.ofproto_parser

    def add_flow(self, priority, match, actions, buffer_id=None, idle_timeout=0, hard_timeout=0):
        """
        Installs a forwarding flow on the switch.
        """
        inst = [self.parser.OFPInstructionActions(self.ofproto.OFPIT_APPLY_ACTIONS,
                                                  actions)]
        if buffer_id is not None:
            mod = self.parser.OFPFlowMod(datapath=self.datapath, buffer_id=buffer_id,
                                         priority=priority, match=match,
                                         instructions=inst, idle_timeout=idle_timeout,
                                         hard_timeout=hard_timeout)
        else:
            mod = self.parser.OFPFlowMod(datapath=self.datapath, priority=priority,
                                         match=match, instructions=inst,
                                         idle_timeout=idle_timeout,
                                         hard_timeout=hard_timeout)
        self.datapath.send_msg(mod)
        logger.debug(f"[FLOW] Installing forwarding flow on dpid={self.datapath.id} priority={priority}")

    def drop_flow(self, priority, match, idle_timeout=0, hard_timeout=0):
        """
        Installs a drop flow on the switch.
        """
        # Empty actions mean drop
        inst = [self.parser.OFPInstructionActions(self.ofproto.OFPIT_APPLY_ACTIONS, [])]
        mod = self.parser.OFPFlowMod(datapath=self.datapath, priority=priority,
                                     match=match, instructions=inst,
                                     idle_timeout=idle_timeout,
                                     hard_timeout=hard_timeout)
        self.datapath.send_msg(mod)
        logger.debug(f"[FLOW] Installing drop flow on dpid={self.datapath.id} priority={priority}")

    def remove_flow(self, match):
        """
        Removes flows matching the specified conditions.
        """
        mod = self.parser.OFPFlowMod(
            datapath=self.datapath,
            command=self.ofproto.OFPFC_DELETE,
            out_port=self.ofproto.OFPP_ANY,
            out_group=self.ofproto.OFPG_ANY,
            match=match
        )
        self.datapath.send_msg(mod)
        logger.debug(f"[FLOW] Removing flow on dpid={self.datapath.id}")
