import { useEffect, useState } from 'react';
import { loadPublishedMembers } from './group_membership';
import { loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

/**
 * True when the creator of the open group published a member list that no
 * longer names this client: the creator removed it.
 *
 * The store is read again whenever `refreshKey` changes. A stored list was
 * checked when it was accepted (from the group's creator, newer than the one
 * before). A store that cannot be read counts as not removed: what a removed
 * client sends is discarded by every member anyway, so nothing depends on
 * this answer but what the view offers.
 */
export function useRemovedFromGroup(
    gate: StorageGate | null | undefined,
    selfRecipientId: string | undefined,
    refreshKey: unknown,
): boolean {
    const [isRemoved, setIsRemoved] = useState(false);

    useEffect(() => {
        if (!gate || !selfRecipientId) return;
        let cancelled = false;
        loadGroupIndex(gate)
            .then((index) => (index.activeId === null ? null : loadPublishedMembers(gate, index.activeId)))
            .then(
                (published) => {
                    if (!cancelled) setIsRemoved(published !== null && !published.members.includes(selfRecipientId));
                },
                () => {
                    if (!cancelled) setIsRemoved(false);
                },
            );
        return () => {
            cancelled = true;
        };
    }, [gate, selfRecipientId, refreshKey]);

    return isRemoved;
}
