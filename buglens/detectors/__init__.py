from . import crash, anr, tombstone, lmk, wakelock, thermal

ALL = [crash.detect, anr.detect, tombstone.detect,
       lmk.detect, wakelock.detect, thermal.detect]