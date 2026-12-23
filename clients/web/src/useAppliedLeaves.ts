import { useEffect, useRef } from 'react';
import { loadInviteState, updateInviteState, withoutSentInvite } from './group_invites';
import { loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

/**
 * Takes out of the open group the people who told its creator they left.
 *
 * Only a creator holds invitations it sent, so this does nothing for anyone
 * else. `removePeer` is the same removal the creator makes by hand: it is
 * what sends everyone the new member list. A leave is acted on once: the
 * invitation it came for is forgotten afterwards, so adding the person back
 * (a new invitation) is not undone by the old leave.
 *
 * The store is read again whenever `refreshKey` or the members change. A
 * store that cannot be read removes nobody.
 */
export function useAppliedLeaves(
    gate: StorageGate | null | undefined,
    memberIds: string[],
    removePeer: (recipientId: string) => void,
    refreshKey: unknown,
): void {
    const applied = useRef(new Set<string>());
    // The removal in force when the store has been read, not when reading began.
    const remove = useRef(removePeer);
    remove.current = removePeer;
    const members = memberIds.join(',');

    useEffect(() => {
        if (!gate || memberIds.length === 0) return;
        let cancelled = false;
        Promise.all([loadGroupIndex(gate), loadInviteState(gate)]).then(
            ([index, state]) => {
                if (cancelled) return;
                const leave = state.sent.find(
                    (invite) =>
                        invite.groupId === index.activeId &&
                        invite.status === 'left' &&
                        memberIds.includes(invite.recipientId) &&
                        !applied.current.has(invite.inviteId),
                );
                if (leave === undefined) return;
                applied.current.add(leave.inviteId);
                // One at a time: the removal changes the members, which runs this again.
                remove.current(leave.recipientId);
                updateInviteState(gate, (latest) => withoutSentInvite(latest, leave.groupId, leave.inviteId)).catch(() => {
                    console.warn('a leave that was acted on could not be cleared');
                });
            },
            () => {},
        );
        return () => {
            cancelled = true;
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [gate, members, refreshKey]);
}
