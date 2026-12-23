import { useCallback, useEffect, useState } from 'react';
import type { IdentityHandle } from '../../../core/bindings/wasm/pkg/index.js';
import type { GroupControlTransport } from './group_control_send';
import { leaveGroup, loadLeftGroup } from './group_leave';
import { loadGroupOrigin } from './group_origin';
import { loadGroupIndex } from './group_store';
import type { StorageGate } from './storage';

export interface LeaveGroupArgs {
    gate: StorageGate | null | undefined;
    identity: InstanceType<typeof IdentityHandle> | undefined;
    selfRecipientId: string | undefined;
    /** A connection whose envelopes are delivered as direct messages. */
    transport: GroupControlTransport | undefined;
    /** The store is read again whenever this changes. */
    refreshKey: unknown;
}

export interface LeaveGroupState {
    /** The open group is someone else's, this client is in it, and the creator can be told. */
    canLeave: boolean;
    /** This client left the open group. */
    isLeft: boolean;
    /** False when this client left and the creator has not been sent the news. */
    isCreatorTold: boolean;
    /** Leave the open group, or tell its creator again after that failed. */
    leave: () => void;
    isLeaving: boolean;
}

interface Stored {
    isOthersGroup: boolean;
    isLeft: boolean;
    isCreatorTold: boolean;
}

const NOT_LEFT: Stored = { isOthersGroup: false, isLeft: false, isCreatorTold: true };

async function loadStored(gate: StorageGate, selfRecipientId: string): Promise<{ groupId: string | null; stored: Stored }> {
    const groupId = (await loadGroupIndex(gate)).activeId;
    if (groupId === null) return { groupId, stored: NOT_LEFT };
    const origin = await loadGroupOrigin(gate, groupId);
    const left = await loadLeftGroup(gate, groupId);
    return {
        groupId,
        stored: {
            isOthersGroup: origin !== null && origin.creatorId !== selfRecipientId,
            isLeft: left !== null,
            isCreatorTold: left === null || left.isCreatorTold,
        },
    };
}

/**
 * Leaving the open group, and whether this client already left it.
 *
 * A store that cannot be read counts as not left and offers no way to leave:
 * nothing is sent on a guess about which group is open.
 */
export function useLeaveGroup({ gate, identity, selfRecipientId, transport, refreshKey }: LeaveGroupArgs): LeaveGroupState {
    const [stored, setStored] = useState<Stored>(NOT_LEFT);
    const [isLeaving, setIsLeaving] = useState(false);
    const [attempts, setAttempts] = useState(0);

    useEffect(() => {
        if (!gate || !selfRecipientId) return;
        let cancelled = false;
        loadStored(gate, selfRecipientId).then(
            (loaded) => {
                if (!cancelled) setStored(loaded.stored);
            },
            () => {
                if (!cancelled) setStored(NOT_LEFT);
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gate, selfRecipientId, refreshKey, attempts]);

    const canReachCreator = Boolean(gate && identity && selfRecipientId && transport);

    const leave = useCallback(() => {
        if (!gate || !identity || !selfRecipientId || !transport) return;
        setIsLeaving(true);
        loadStored(gate, selfRecipientId)
            .then(({ groupId }) => {
                if (groupId === null) throw new Error('no group is open');
                return leaveGroup({ gate, identity, selfRecipientId, groupId, transport });
            })
            .catch(() => {
                console.warn('leaving the group failed');
            })
            .finally(() => {
                setIsLeaving(false);
                setAttempts((count) => count + 1);
            });
    }, [gate, identity, selfRecipientId, transport]);

    return {
        canLeave: canReachCreator && stored.isOthersGroup && !stored.isLeft,
        isLeft: stored.isLeft,
        isCreatorTold: stored.isCreatorTold,
        leave,
        isLeaving,
    };
}
