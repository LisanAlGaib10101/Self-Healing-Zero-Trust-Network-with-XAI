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

    def add_flow(self, priority, match, actions, buffer_id=None, idle_timeout=0, hard_timeout=0, cookie=None):
        """
        Installs a forwarding flow on the switch.

        ``cookie`` is only passed to OFPFlowMod when given, so existing callers
        produce exactly the same message as before.
        """
        inst = [self.parser.OFPInstructionActions(self.ofproto.OFPIT_APPLY_ACTIONS,
                                                  actions)]
        extra = {}
        if cookie is not None:
            extra['cookie'] = cookie
        if buffer_id is not None:
            mod = self.parser.OFPFlowMod(datapath=self.datapath, buffer_id=buffer_id,
                                         priority=priority, match=match,
                                         instructions=inst, idle_timeout=idle_timeout,
                                         hard_timeout=hard_timeout, **extra)
        else:
            mod = self.parser.OFPFlowMod(datapath=self.datapath, priority=priority,
                                         match=match, instructions=inst,
                                         idle_timeout=idle_timeout,
                                         hard_timeout=hard_timeout, **extra)
        self.datapath.send_msg(mod)
        logger.debug(f"[FLOW] Installing forwarding flow on dpid={self.datapath.id} priority={priority}")

    def drop_flow(self, priority, match, idle_timeout=0, hard_timeout=0, cookie=None, flags=None):
        """
        Installs a drop flow on the switch.

        ``cookie`` and ``flags`` are optional and only forwarded to OFPFlowMod when
        given, so existing callers produce exactly the same message as before.
        Returns the flow-mod message that was sent (its ``xid`` is set by send_msg).
        """
        # Empty actions mean drop
        inst = [self.parser.OFPInstructionActions(self.ofproto.OFPIT_APPLY_ACTIONS, [])]
        kwargs = dict(datapath=self.datapath, priority=priority,
                      match=match, instructions=inst,
                      idle_timeout=idle_timeout,
                      hard_timeout=hard_timeout)
        if cookie is not None:
            kwargs['cookie'] = cookie
        if flags is not None:
            kwargs['flags'] = flags
        mod = self.parser.OFPFlowMod(**kwargs)
        self.datapath.send_msg(mod)
        logger.debug(f"[FLOW] Installing drop flow on dpid={self.datapath.id} priority={priority}")
        return mod

    def send_barrier(self):
        """
        Sends an OFPBarrierRequest. The switch answers with a barrier reply only after
        every earlier message (e.g. a flow-mod) has been processed, which is how callers
        can confirm that a rule was really installed. Returns the request (with xid).
        """
        req = self.parser.OFPBarrierRequest(self.datapath)
        self.datapath.send_msg(req)
        return req

    def remove_flow(self, match, cookie=None, cookie_mask=None):
        """
        Removes flows matching the specified conditions. With ``cookie`` and
        ``cookie_mask`` only flows carrying that cookie are removed (so, for
        example, the self-healing DROP rules, cookie 0, are left alone).
        """
        extra = {}
        if cookie is not None:
            extra['cookie'] = cookie
            extra['cookie_mask'] = cookie_mask if cookie_mask is not None else 0xFFFFFFFFFFFFFFFF
        mod = self.parser.OFPFlowMod(
            datapath=self.datapath,
            command=self.ofproto.OFPFC_DELETE,
            out_port=self.ofproto.OFPP_ANY,
            out_group=self.ofproto.OFPG_ANY,
            match=match,
            **extra
        )
        self.datapath.send_msg(mod)
        logger.debug(f"[FLOW] Removing flow on dpid={self.datapath.id}")
