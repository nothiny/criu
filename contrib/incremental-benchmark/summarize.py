#!/usr/bin/env python3
"""Validate the two benchmark suites and write samples.csv and summary.csv."""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
from statistics import median, quantiles

PHASES = ('restore_ms', 'modify_ms', 'recapture_ms', 'child_restore_ms')
SUITES = [
    ('primary', 9, [1], ['upstream', 'full', 'incremental']),
    ('sweep', 5, [0, 10, 100], ['full', 'incremental']),
]


def read_suite(directory, name, rounds, rates, modes):
    path = directory / (name + '.jsonl')
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    expected = {(rate, mode, i) for rate in rates for mode in modes for i in range(rounds + 1)}
    actual = {(r['dirty_pct'], r['mode'], r['sample']) for r in rows}
    if len(rows) != len(expected) or actual != expected:
        raise ValueError(f'{path} has missing, duplicate or unexpected trials')

    digests = {}
    for row in rows:
        rate = row['dirty_pct']
        pages = 262144
        dirty = round(pages * rate / 100)
        inherited = pages - dirty if row['mode'] == 'incremental' else 0
        digest = digests.setdefault(rate, row['before_sha256'])
        trial = (name, rate, row['mode'], row['sample'])
        if not row['verified'] or digest != row['before_sha256'] or digest != row['after_sha256']:
            raise ValueError(f'Inconsistent SHA-256 for {trial}')
        if row['mib'] != 1024 or row['pages'] != pages or row['dirty_pages'] != dirty:
            raise ValueError(f'Unexpected workload for {trial}')
        if row['inherited_pages'] != inherited:
            raise ValueError(f'Unexpected page inheritance for {trial}')
        if not row['image_bytes'] >= row['pages_bytes'] >= (pages - inherited) * 4096:
            raise ValueError(f'Invalid image size for {trial}')
        row['suite'] = name
        row['image_mib'] = row['image_bytes'] / (1024 * 1024)
        row['timed_sum_ms'] = round(sum(row[k] for k in PHASES), 3)
    return rows


def summarize(rows):
    groups = defaultdict(list)
    for row in rows:
        if row['sample'] != 0:
            groups[row['dirty_pct'], row['mode']].append(row)
    for (rate, mode), trials in sorted(groups.items()):
        stats = dict(dirty_pct=rate, mode=mode, n=len(trials))
        for field in (*PHASES, 'timed_sum_ms', 'image_mib', 'inherited_pages'):
            values = [trial[field] for trial in trials]
            stats[field] = round(median(values), 3)
            if field == 'recapture_ms':
                q1, _, q3 = quantiles(values, n=4, method='inclusive')
                stats.update(q1_ms=round(q1, 3), q3_ms=round(q3, 3))
        yield stats


def write_csv(path, rows):
    with path.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='directory containing primary.jsonl and sweep.jsonl')
    directory = parser.parse_args().directory
    rows = [r for suite in SUITES for r in read_suite(directory, *suite)]
    summary = list(summarize(rows))
    write_csv(directory / 'samples.csv', rows)
    write_csv(directory / 'summary.csv', summary)
    print(f"Verified {len(rows)} trials including warmups, {sum(r['n'] for r in summary)} measured")


if __name__ == '__main__':
    main()
