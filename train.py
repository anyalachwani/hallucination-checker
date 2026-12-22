#!/usr/bin/env python3
"""Trains 10 agents and tests them on claims they never saw.   Run: python3 train.py"""
from multiprocessing import Pool

from agent import SIMPLE, Agent, evaluate, load_claims, make_rounds, strategies

TESTS = [('Training claims, 30% fake', 'train', 0.3), ('Test claims, 30% fake', 'test', 0.3), ('Test claims, 10% fake', 'test', 0.1)]
ROUNDS = 10000


def rounds_for(which, rate):
    train, test = load_claims()
    return make_rounds(train if which == 'train' else test, ROUNDS, rate)


def train_one(seed):
    agent = Agent(load_claims()[0], seed=seed)
    agent.train(agent.total)
    return [evaluate(agent.choose, rounds_for(which, rate)) for _, which, rate in TESTS]


def mean(values):
    values = list(values)
    return sum(values) / len(values)


def row(name, r):
    print('  %-44s %7.2f %14.0f%% %17.0f%%' % (name, r['points'], 100 * r['fakes_trusted'], 100 * r['reals_flagged']))


def main():
    train, test = load_claims()
    both = {c['n'] for c in train} & {c['n'] for c in test}
    print('%d training claims, %d test claims, %d in both' % (len(train), len(test), len(both)))
    print('Training 10 agents...')
    with Pool(4) as pool:
        results = pool.map(train_one, range(1, 11), chunksize=1)
    for i, (title, which, rate) in enumerate(TESTS):
        rounds = rounds_for(which, rate)
        print('\n%s\n  %-44s %7s %15s %18s' % (title, 'Strategy', 'Points', 'Fakes trusted', 'Real ones flagged'))
        scores = {name: evaluate(choose, rounds) for name, choose in strategies(train).items()}
        runs = [r[i] for r in results]
        row('Q-LEARNING AGENT (average of 10)', {k: mean(r[k] for r in runs) for k in ('points', 'fakes_trusted', 'reals_flagged')})
        for name, r in scores.items():
            row(name, r)
        points = [r['points'] for r in runs]
        gap = [mean(r['per_round'][j] for r in runs) - scores[SIMPLE]['per_round'][j] for j in range(ROUNDS)]
        m = mean(gap)
        margin = 1.96 * (mean((g - m) ** 2 for g in gap) / ROUNDS) ** 0.5
        print('  Agents ranged from %.2f to %.2f. Average lead over "%s": %.2f (+/- %.2f)' % (min(points), max(points), SIMPLE, m, margin))


if __name__ == '__main__':
    main()
