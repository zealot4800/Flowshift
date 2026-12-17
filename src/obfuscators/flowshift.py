"""FlowShift: a frozen policy applied to traffic.

A policy reshapes one class's flows toward a target profile within a bandwidth budget, epoch by
epoch (`Morph`: plan, act, verify): padding, fragmentation, dummy packets and gap filling.
`FlowShift` morphs each flow with a policy drawn from its class's bank.

The policy generation, search, and storage modules fit the banks on training and validation flows.
"""
import numpy as np

from .. import dataset
from ..config import policy_parameters
from ..dataset import MTU

EDGES = np.asarray(dataset.SIZE_BINS)
BINS = len(EDGES) - 1
CELLS = 2 * BINS                              # (direction, size bin)
HEADER_BYTES, SYNC_BYTES = 40, 16             # per extra fragment; per epoch with an action
MAX_FRAGMENTS = 8
SLACK = MAX_FRAGMENTS + SYNC_BYTES            # the first piece also carries the split remainder and maybe the header


def cells(directions, sizes):
    return directions * BINS + np.searchsorted(EDGES, np.minimum(sizes, MTU), 'right') - 1


class Morph:
    """Plan-Act-Verify for one source class, as one policy says."""
    def __init__(self, entry, epoch_ns):
        self.epoch, self.rate = epoch_ns, entry['rate']
        if not self.rate:                                               # the class is left as it is
            return
        self.move = np.cumsum(entry['move'], axis=1)
        self.share, self.expand = np.asarray(entry['share']), entry['expand']
        self.profile = np.asarray(entry['profile'])
        self.gap = np.asarray(entry['gap'], dtype=np.float64)
        self.low, self.high = np.asarray(entry['low']), np.asarray(entry['high'])
        self.allowance = self.rate * entry['pace'] * epoch_ns / 1e9    # credit per epoch of the flow's lifetime
        self.burst = np.asarray(entry['burst'], dtype=np.int64)        # dummies per run, per direction
        self.spacing = np.minimum(np.asarray(entry['spacing'], dtype=np.float64), epoch_ns / (self.burst + 1))

    def _sizing(self, directions, sizes, rng):
        """Sizing rule: the pieces each real packet would leave as, and what that costs.

        A packet planned into a smaller bin is cut into the number of equal
        pieces nearest its target size for which every piece stays in that bin;
        if no count up to MAX_FRAGMENTS does, it leaves whole.
        """
        cell = cells(directions, sizes)
        goal = directions * BINS + np.minimum((rng.random(len(sizes))[:, None] > self.move[cell]).sum(axis=1), BINS - 1)
        target = np.rint(self.low[goal] + rng.random(len(sizes)) * (self.high[goal] - self.low[goal])).astype(np.int64)
        payload, edge = sizes - HEADER_BYTES, goal % BINS
        top = EDGES[edge + 1] - 1 - SLACK - HEADER_BYTES                    # largest piece payload inside the goal bin
        bottom = np.maximum(EDGES[edge] - HEADER_BYTES, 8)                  # smallest
        fewest = -(-payload // np.maximum(top, 1))
        most = np.minimum(payload // bottom, MAX_FRAGMENTS)
        ideal = np.rint(payload / np.maximum(target - HEADER_BYTES, 8)).astype(np.int64)
        count = np.clip(ideal, fewest, np.maximum(most, fewest))
        down = (goal < cell) & (top >= bottom) & (fewest <= most) & (count >= 2)
        pieces = np.where(down, count, 1)
        padded = np.where(goal > cell, np.maximum(sizes, np.minimum(target, MTU)), sizes)
        return pieces, padded, (padded - sizes) + HEADER_BYTES * (pieces - 1)

    def _dummies(self, direction, number, rng):
        """Cells and sizes of `number` dummies in one direction (or both, for None), drawn from the decoy profile."""
        weights = self.profile.copy()
        if direction is not None:
            weights[np.arange(CELLS) // BINS != direction] = 0
        if number == 0 or weights.sum() <= 0:
            return np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
        cell = rng.choice(CELLS, number, p=weights / weights.sum())
        return cell, np.rint(self.low[cell] + rng.random(number) * (self.high[cell] - self.low[cell])).astype(np.int64)

    def _schedule(self, epoch, cell, size, rng):
        """(time, direction, size) of an epoch's dummies, by time: each run of a direction's burst length
        starts at a random moment and its dummies follow at the target's short IAT."""
        direction = cell // BINS
        order = np.argsort(direction, kind='stable')
        direction, size = direction[order], size[order]
        rank = np.arange(len(direction)) - np.searchsorted(direction, direction)   # place among its direction's dummies
        burst = self.burst[direction]
        _, run = np.unique(direction * (len(direction) + 1) + rank // burst, return_inverse=True)
        start = rng.random(len(np.unique(run))) * (self.epoch - 1)
        at = epoch * self.epoch + np.minimum(start[run] + (rank % burst) * self.spacing[direction], self.epoch - 1).astype(np.int64)
        order = np.argsort(at, kind='stable')
        return np.column_stack([at[order], direction[order], size[order]])

    def apply(self, trace, rng):
        if self.rate == 0:                                              # a class left as it is
            return trace, np.arange(len(trace))
        times, directions, sizes = trace.T
        pieces, padded, price = self._sizing(directions, sizes, rng)
        epochs = times // self.epoch
        first = np.searchsorted(epochs, np.arange(int(epochs[-1]) + 3))
        finish = int(times[-1])                                         # no gap filling after the last real packet
        last = np.full(2, int(times[0]))                                # latest emission per direction
        rule = [bool(np.isfinite(gap) and gap > 0) for gap in self.gap]  # per direction: is there a gap rule
        credit, emitted, rows, dummies = 0., np.zeros(CELLS), [], np.zeros((0, 3), dtype=np.int64)
        # Most epochs of a sparse flow hold no real packet, no silence to fill and no shortfall: a step with
        # nothing to work on is skipped. No skipped step draws a random number, so the result is the same.
        for epoch in range(len(first) - 1):
            real = np.arange(first[epoch], first[epoch + 1])
            if epochs[0] <= epoch <= epochs[-1]:                       # credit for time, while the flow lasts
                credit += self.allowance
            header = SYNC_BYTES if not len(dummies) else 0             # owed by the epoch's first action
            if len(dummies):
                dummies[0, 2] += SYNC_BYTES
                rows.append(np.column_stack([dummies, np.full(len(dummies), -1)]))
            owner = real
            if len(real):
                # Act: reshape each real packet if the credit earned so far pays for it.
                use = np.zeros(len(real), dtype=bool)
                marked = -1                                             # the packet carrying the header
                for k, (cost, earned) in enumerate(zip(price[real].tolist(), (self.rate * sizes[real]).tolist())):
                    if cost and cost + header <= credit:
                        credit -= cost + header
                        use[k], marked, header = True, (k if header else marked), 0
                    credit += earned
                count = np.where(use, pieces[real], 1)
                owner = np.repeat(real, count)
                share = (sizes[owner] - HEADER_BYTES) // np.repeat(count, count)
                lead = np.concatenate(([0], np.cumsum(count)[:-1]))     # first piece of each packet
                size = np.where(np.repeat(count, count) > 1, share + HEADER_BYTES, np.where(np.repeat(use, count), padded[owner], sizes[owner]))
                split = count > 1
                size[lead[split]] += (sizes[real][split] - HEADER_BYTES) - share[lead[split]] * count[split]
                if marked >= 0:
                    size[lead[marked]] += SYNC_BYTES
                rows.append(np.column_stack([times[owner], directions[owner], size, owner]))
                emitted += np.bincount(cells(directions[owner], size), minlength=CELLS)
            # Gap rule: no silence in a direction longer than the decoy's typical longest gap.
            stop = min((epoch + 1) * self.epoch, finish)
            for direction in (0, 1):
                gap = self.gap[direction]
                sent = (np.concatenate([times[owner][directions[owner] == direction], dummies[dummies[:, 1] == direction, 0]])
                        if len(owner) or len(dummies) else dummies[:0, 0])
                if rule[direction]:
                    fill, at = [], last[direction]
                    for moment in [*(np.sort(sent).tolist() if len(sent) else ()), stop]:
                        while moment - at > gap and at + gap < stop:
                            at = int(at + gap)
                            fill.append(at)
                        at = max(at, moment)
                    if fill:                                            # a silence to fill
                        cell, size = self._dummies(direction, len(fill), rng)
                        due = size.copy()
                        if len(due):
                            due[0] += header                            # the epoch's first action carries the header
                        paid = np.cumsum(due) <= credit                 # in time order, while credit lasts
                        paid &= np.cumsum(~paid) == 0
                        if paid.any():
                            fill, size = np.asarray(fill[:len(cell)], dtype=np.int64)[paid], size[paid]
                            size[0] += header
                            credit -= size.sum()
                            header = 0
                            np.add.at(emitted, cell[paid], 1)
                            rows.append(np.column_stack([fill, np.full(len(fill), direction), size, np.full(len(fill), -1)]))
                            sent = np.concatenate([sent, fill])
                if len(sent):
                    last[direction] = max(last[direction], int(sent.max()))
            if epoch >= len(first) - 2 or first[epoch + 1] == 0:
                dummies = dummies[:0]
                continue
            # Verify what was emitted against the decoy's profile; plan the shortfall as dummies.
            short = np.maximum(self.share * self.expand * first[epoch + 1] - emitted, 0) * (self.profile > 0)
            count = short.astype(np.int64) + (rng.random(CELLS) < short - short.astype(np.int64))
            if not count.any():                                         # no shortfall: no dummies
                dummies = dummies[:0]
                continue
            cell = rng.permutation(np.repeat(np.arange(CELLS), count))
            size = np.rint(self.low[cell] + rng.random(len(cell)) * (self.high[cell] - self.low[cell])).astype(np.int64)
            paid = np.cumsum(size) + SYNC_BYTES <= credit              # volume rule, within earned credit
            cell, size = cell[paid], size[paid]
            credit -= size.sum() + (SYNC_BYTES if len(cell) else 0)
            np.add.at(emitted, cell, 1)
            dummies = self._schedule(epoch + 1, cell, size, rng) if len(cell) else dummies[:0]
        out = np.concatenate(rows)
        out = out[np.argsort(out[:, 0], kind='stable')]
        return out[:, :3], out[:, 3]


class FlowShift:
    """Each flow is morphed by a policy drawn from its class's bank."""
    def __init__(self, banks, epoch_ns):
        self.banks = [[Morph(entry, epoch_ns) for entry in bank] for bank in banks]

    def apply(self, trace, rng, label):
        bank = self.banks[label]
        return bank[int(rng.integers(len(bank))) if len(bank) > 1 else 0].apply(trace, rng)


def candidates(config, link_bps):
    from ..policy_store import policies
    parameters = policy_parameters(config, 'flowshift')
    banks = [record['bank'] for record in policies(config, parameters, link_bps)]
    morphed = [bank for bank in banks if bank[0]['rate']]
    label = f'{len(morphed)} of {len(banks)} classes morphed, {sum(map(len, morphed))} policies'
    return {label: FlowShift(banks, int(parameters['epoch_ms'] * 1e6))}
