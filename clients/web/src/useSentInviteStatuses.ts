import { useEffect, useState } from 'react';
import { loadInviteState, type SentInvite } from './group_invites';
import { loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

export type InviteStatus = SentInvite['status'];

const NONE: ReadonlyMap<string, InviteStatus> = new Map();

/**
 * What each person this client invited to the open group did, by recipient
 * ID. Only a group's creator sends invitations, so for anyone else, and for a
 * person added before invitations existed, there is no entry.
 *
 * The store is read again whenever `refreshKey` changes. A store that cannot
 * be read gives no entries: a status is information, not a control, so its
 * absence withholds nothing.
 */
export function useSentInviteStatuses(
    gate: StorageGate | null | undefined,
    refreshKey: unknown,
): ReadonlyMap<string, InviteStatus> {
    const [statuses, setStatuses] = useState(NONE);

    useEffect(() => {
        if (!gate) return;
        let cancelled = false;
        Promise.all([loadGroupIndex(gate), loadInviteState(gate)]).then(
            ([index, state]) => {
                if (cancelled) return;
                const sent = state.sent.filter((invite) => invite.groupId === index.activeId);
                setStatuses(new Map(sent.map((invite) => [invite.recipientId, invite.status])));
            },
            () => {
                if (!cancelled) setStatuses(NONE);
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gate, refreshKey]);

    return statuses;
}
