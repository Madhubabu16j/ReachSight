"""Cloud translators: AWS, Azure and Google Cloud exports → the ReachSight model."""
import functools


class CollectError(ValueError):
    """The export could not be read. Raised instead of any other error, so bad input never crashes."""


def guarded(fn):
    @functools.wraps(fn)
    def wrap(*a, **kw):
        try:
            return fn(*a, **kw)
        except CollectError:
            raise
        except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, StopIteration) as e:
            raise CollectError(f"export not understood: {type(e).__name__}: {e}") from None
    return wrap
