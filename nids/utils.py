def cleanup_old(dq, current_time, window_seconds):
    while dq and (current_time - dq[0] > window_seconds):
        dq.popleft()


def cleanup_old_tuple(dq, current_time, window_seconds):
    while dq and (current_time - dq[0][0] > window_seconds):
        dq.popleft()
