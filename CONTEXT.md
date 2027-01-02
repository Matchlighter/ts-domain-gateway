# Headscale Domain Proxies

Identity-aware synthetic DNS allocation and TCP egress through Tailnet subnet routing.

## Language

**Egress assignment**:
The local declaration of an egress instance's synthetic ranges. It is the startup authority for that instance.
_Avoid_: gateway configuration, route configuration

**Gateway cluster**:
All egress instances carrying one gateway tag and able to serve the same synthetic ranges and backend reachability. Any member may receive an authorized flow.
_Avoid_: gateway node, primary gateway

**Route discovery**:
DNS's view of each gateway tag's synthetic ranges, taken from the routes that tag's nodes are primary for in Tailnet status. It is operational state; the egress assignment stays the authority.
_Avoid_: route configuration, route ownership
