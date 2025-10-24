def bucketize(ts: float, bin_size: float) -> float:
    if ts is None:
        return 0.0
    return float(int(ts // bin_size) * bin_size)

