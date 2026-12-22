"""The reinforcement learning part: an agent learns which AI claims are worth a lookup.

The game: one round is 10 claims (some real, some fake) and only 3 lookups.
For each claim the agent picks an action and gets a reward.
The method is tabular Q-learning: a table holds a score for every (state, action) pair,
and the agent improves those scores by playing many rounds.
"""
import json
import os
import random

CLAIMS = 10     # claims per round
LOOKUPS = 3     # lookups per round

TRUST, FLAG, LOOK = 0, 1, 2
ACTIONS = ['Trust', 'Flag', 'Look up']

RIGHT = 1.0           # trusted a real claim, or flagged a fake one
TRUSTED_FAKE = -5.0   # the worst mistake
FLAGGED_REAL = -2.0
LOOKED_UP = 0.75      # always right, but a lookup costs 0.25

FLAWS = ['web', 'inject', 'memory', 'other']
N_CLUES = 15          # 3 for package names + 4 flaw types x 3 score bands
N_STATES = N_CLUES * (LOOKUPS + 1) * CLAIMS


def load_claims():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'claims.json')
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    return data['train'], data['test']


# ---------------------------------------------------------------- the game

def clue(claim):
    """What the agent sees about a claim: a number from 0 to 14. Never the answer."""
    if claim['k'] == 'pkg':
        words = len(claim['n'].split('-'))
        return min(words, 4) - 2                       # 2, 3, or 4+ words in the name
    band = 0 if claim['score'] < 7 else 1 if claim['score'] < 9 else 2
    return 3 + FLAWS.index(claim['flaw']) * 3 + band   # flaw type and claimed score


def state(clue_number, lookups_left, claims_left):
    """Pack the three things the agent knows into one row number of the Q table."""
    return (clue_number * (LOOKUPS + 1) + lookups_left) * CLAIMS + claims_left - 1


def reward(action, fake):
    if action == LOOK:
        return LOOKED_UP
    if action == FLAG:
        return RIGHT if fake else FLAGGED_REAL
    return TRUSTED_FAKE if fake else RIGHT


def make_pools(claims):
    """Sort claims into piles so a round can draw real and fake ones separately."""
    pools = {('pkg', 0): [], ('pkg', 1): [], ('cve', 0): [], ('cve', 1): []}
    for c in claims:
        pools[c['k'], c['fake']].append(c)
    return pools


def deal(pools, rng, fake_rate=0.3):
    """Draw the 10 claims for one round."""
    hand = []
    for _ in range(CLAIMS):
        kind = 'pkg' if rng.random() < 0.5 else 'cve'
        pile = pools[kind, 1 if rng.random() < fake_rate else 0]
        hand.append(pile[int(rng.random() * len(pile))])
    return hand


# --------------------------------------------------------------- the agent

def best_action(scores, lookups_left):
    """The action with the highest score. Looking up is only allowed with lookups left."""
    best = TRUST if scores[TRUST] >= scores[FLAG] else FLAG
    if lookups_left > 0 and scores[LOOK] > scores[best]:
        best = LOOK
    return best


class Agent:
    def __init__(self, claims, seed=1, rounds=200000, fake_rate=0.3):
        self.rng = random.Random(seed)
        self.pools = make_pools([dict(c, clue=clue(c)) for c in claims])
        self.total = rounds
        self.fake_rate = fake_rate
        self.done = 0
        self.Q = [[0.0, 0.0, 0.0] for _ in range(N_STATES)]   # what each action is worth
        self.seen = [[0, 0, 0] for _ in range(N_STATES)]      # how often it was tried

    def choose(self, clue_number, lookups_left, claims_left):
        return best_action(self.Q[state(clue_number, lookups_left, claims_left)], lookups_left)

    def train(self, rounds):
        for _ in range(min(rounds, self.total - self.done)):
            self.play_one_round()

    def play_one_round(self):
        rng, Q = self.rng, self.Q
        # Explore: try random actions a lot at first, and less as the agent learns.
        explore = max(0.05, 1 - self.done / (self.total * 0.6))
        hand = deal(self.pools, rng, self.fake_rate)
        lookups = LOOKUPS
        for i, claim in enumerate(hand):
            left = CLAIMS - i
            s = state(claim['clue'], lookups, left)
            if rng.random() < explore:
                action = int(rng.random() * (3 if lookups else 2))
            else:
                action = best_action(Q[s], lookups)
            points = reward(action, claim['fake'])
            if action == LOOK:
                lookups -= 1

            # The best score the agent expects from the rest of the round.
            future = 0.0
            if left > 1:
                nxt = Q[state(hand[i + 1]['clue'], lookups, left - 1)]
                future = nxt[best_action(nxt, lookups)]

            # The Q-learning update: move the old score a step towards what just happened.
            self.seen[s][action] += 1
            step = 1 / self.seen[s][action] ** 0.7
            Q[s][action] += step * (points + future - Q[s][action])
        self.done += 1


# ------------------------------------------------- strategies to compare with

def clue_odds(claims, fake_rate=0.3):
    """For each clue: (share of claims that are fake, how common the clue is)."""
    fake, real = [0.0] * N_CLUES, [0.0] * N_CLUES
    for (kind, is_fake), pile in make_pools(claims).items():
        for c in pile:
            if is_fake:
                fake[clue(c)] += 0.5 * fake_rate / len(pile)
            else:
                real[clue(c)] += 0.5 * (1 - fake_rate) / len(pile)
    return [(f / (f + r) if f + r else 0.0, f + r) for f, r in zip(fake, real)]


def planned_strategy(odds):
    """The best plan if the training odds were exactly right, worked out backwards.

    It is told the odds up front. The agent has to discover them by playing.
    """
    plan, value = {}, [0.0] * (LOOKUPS + 1)
    for left in range(1, CLAIMS + 1):
        new_value = [0.0] * (LOOKUPS + 1)
        for lookups in range(LOOKUPS + 1):
            for c, (p, common) in enumerate(odds):
                options = [p * TRUSTED_FAKE + (1 - p) * RIGHT + value[lookups],
                           p * RIGHT + (1 - p) * FLAGGED_REAL + value[lookups]]
                if lookups:
                    options.append(LOOKED_UP + value[lookups - 1])
                best = max(range(len(options)), key=options.__getitem__)
                plan[state(c, lookups, left)] = best
                new_value[lookups] += common * options[best]
        value = new_value
    return lambda c, lookups, left: plan[state(c, lookups, left)]


PLAN, SIMPLE, RANDOM = 'Plan calculated from the training odds', 'Look up the first 3, then guess from clues', 'Random choices'


def strategies(claims):
    odds, rng = clue_odds(claims), random.Random(99)
    # Below a 1 in 3 chance of being fake, trusting pays better than flagging.
    guess = [FLAG if p > 1 / 3 else TRUST for p, _ in odds]
    return {
        PLAN: planned_strategy(odds),
        SIMPLE: lambda c, lookups, left: LOOK if lookups else guess[c],
        'Look up the first 3, trust the rest': lambda c, lookups, left: LOOK if lookups else TRUST,
        RANDOM: lambda c, lookups, left: int(rng.random() * (3 if lookups else 2)),
        'Trust everything': lambda c, lookups, left: TRUST,
    }


def make_rounds(claims, count, fake_rate=0.3, seed=12345):
    """Fixed rounds, so every strategy is tested on exactly the same claims."""
    pools, rng = make_pools(claims), random.Random(seed)
    return [[(clue(c), c['fake']) for c in deal(pools, rng, fake_rate)] for _ in range(count)]


def evaluate(choose, rounds):
    """Play the rounds and return average points and mistakes. No learning happens here."""
    fakes = trusted = reals = flagged = lookups_used = 0
    per_round = []
    for hand in rounds:
        lookups, points = LOOKUPS, 0.0
        for i, (c, fake) in enumerate(hand):
            action = choose(c, lookups, CLAIMS - i)
            points += reward(action, fake)
            if action == LOOK:
                lookups -= 1
            if fake:
                fakes += 1
                trusted += action == TRUST
            else:
                reals += 1
                flagged += action == FLAG
        lookups_used += LOOKUPS - lookups
        per_round.append(points)
    return {'points': sum(per_round) / len(rounds), 'fakes_trusted': trusted / fakes, 'reals_flagged': flagged / reals,
            'lookups': lookups_used / len(rounds), 'per_round': per_round}
