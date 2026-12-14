# Variante SOREL-20M (PRIVÉE, non distribuable sans accord écrit de Sophos) :
# LightGBM sur les vecteurs EMBER v2 (2381) fournis par SOREL, mesuré sur leur découpage temporel de test.
import sys, json, time
import numpy as np
import lightgbm as lgb

D = 2381
S = "/data/sorel"
OUT = sys.argv[1]
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 1000

def load(name):
    y = np.fromfile(f"{S}/sorel_{name}.y", dtype=np.int8)
    x = np.memmap(f"{S}/sorel_{name}.x", dtype=np.float32, mode="r", shape=(len(y), D))
    return x, y

class Seq(lgb.Sequence):
    def __init__(self, x, idx):
        self.x, self.idx, self.batch_size = x, idx, 8192
    def __getitem__(self, i):
        return np.asarray(self.x[self.idx[i]], dtype=np.float64)
    def __len__(self):
        return len(self.idx)

rng = np.random.default_rng(42)
xtr, ytr = load("train")
idx = np.arange(len(ytr))
print("train", len(idx), "malveillants", int(ytr.sum()), flush=True)
xv, yv = load("valid")
pick = np.sort(rng.choice(len(yv), 40000, replace=False))
es_x, es_y = np.asarray(xv[pick]), yv[pick].astype(np.float32)

T0 = time.time()
def ckpt(env):
    if env.iteration % 25 == 0:
        print("iter", env.iteration, "t", int(time.time() - T0), flush=True)
    if env.iteration % 100 == 99:
        env.model.save_model(OUT + ".ckpt.txt")

params = dict(objective="binary", learning_rate=0.1, num_leaves=64, min_data_in_leaf=50,
              feature_fraction=0.4, bagging_fraction=0.5, bagging_freq=1, max_bin=63,
              num_threads=4, force_col_wise=True, verbose=-1, metric=["auc", "binary_logloss"])
dtrain = lgb.Dataset(Seq(xtr, idx), label=ytr.astype(np.float32),
                     params={"max_bin": 63, "verbose": -1, "force_col_wise": True}, free_raw_data=True)
dtrain.construct()
print("dataset construit en", int(time.time() - T0), "s", flush=True)
dval = lgb.Dataset(es_x, label=es_y, reference=dtrain)
bst = lgb.train(params, dtrain, ROUNDS, valid_sets=[dval], valid_names=["es"],
                callbacks=[lgb.log_evaluation(25), lgb.early_stopping(60), ckpt])
bst.save_model(OUT + ".txt", num_iteration=bst.best_iteration)
print("entraîné en", int(time.time() - T0), "s, arbres", bst.num_trees(), flush=True)

xt, yt = load("test")
p = np.concatenate([bst.predict(np.asarray(xt[i:i + 50000]), num_iteration=bst.best_iteration) for i in range(0, len(yt), 50000)])
np.save(OUT + ".test.p.npy", p)
ben, mal = p[yt == 0], p[yt == 1]
from sklearn.metrics import roc_auc_score
out = {"test_n": int(len(yt)), "test_malicious": int(yt.sum()), "auc": float(roc_auc_score(yt, p)), "thresholds": {}}
for fpr in [1e-2, 1e-3, 1e-4]:
    thr = float(np.quantile(ben, 1 - fpr))
    out["thresholds"][str(fpr)] = {"threshold": thr, "fpr_measured": float((ben >= thr).mean()), "tpr": float((mal >= thr).mean())}
print(json.dumps(out, indent=1), flush=True)
json.dump(out, open(OUT + ".metrics.json", "w"), indent=1)
