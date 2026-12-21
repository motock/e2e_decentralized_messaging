import React from 'react';
import { connectRelays, splitRelayList, type RelayOps } from './multi_relay_transport';

/**
 * A relay transport for looking up OTHER accounts' public data (a peer's signed
 * device list). It is built without an auth signer, so its socket never proves
 * who the user is: the relay cannot tie "who asked about this peer" to the
 * identity that authenticated a mailbox on another socket. `relayUrl` is one
 * address or a comma-separated list. Memoized on `relayUrl`; a superseded
 * instance is closed.
 */
export function usePeerLookupTransport(relayUrl: string): RelayOps {
    const transport = React.useMemo(() => connectRelays(splitRelayList(relayUrl)), [relayUrl]);
    const previousRef = React.useRef<RelayOps | null>(null);
    React.useEffect(() => {
        const previous = previousRef.current;
        previousRef.current = transport;
        if (previous && previous !== transport) previous.close();
    }, [transport]);
    return transport;
}
