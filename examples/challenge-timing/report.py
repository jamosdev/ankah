"""Summarize successful timings conditionally, retaining all trials in the input."""
import math


def percentile(values, quantile):
    return sorted(values)[max(0, math.ceil(len(values) * quantile) - 1)] if values else None


def summarize(trials):
    groups = {}
    for trial in trials:
        groups.setdefault((trial['cpu'], trial['mode']), []).append(trial)
    output = []
    for (cpu, mode), rows in sorted(groups.items()):
        passed = [r for r in rows if r.get('success')]
        values = [r['accepted_proof_ms'] for r in passed]
        output.append({'cpu': cpu, 'simulation': cpu == .25, 'mode': mode, 'trials': len(rows),
                       'successes': len(passed), 'failures': len(rows) - len(passed),
                       'timeouts': sum(bool(r.get('timeout')) for r in rows),
                       'conditional_p50_ms': percentile(values, .5),
                       'conditional_p95_ms': percentile(values, .95), 'conditional_max_ms': max(values, default=None)})
    return output
