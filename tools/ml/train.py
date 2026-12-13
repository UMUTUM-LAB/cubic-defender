# Entraînement du modèle NGUBA sur les vecteurs produits par nguba-ml-tool.
import sys, json, time, os
import numpy as np
import lightgbm as lgb

D = 2470
VEC = "/data/vec"
OUT = sys.argv[1]
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 800
TRAIN = [("win32_train", 0.32), ("win64_train", 0.45), ("dotnet_train", 0.5)]
TESTS = ["win32_test", "win64_test", "dotnet_test", "challenge"]


def load(name):
    y = np.fromfile(f"{VEC}/{name}.y", dtype=np.int8)
    x = np.memmap(f"{VEC}/{name}.x", dtype=np.float32, mode="r", shape=(len(y), D))
    return x, y


class Seq(lgb.Sequence):
    def __init__(self, x, idx):
        self.x, self.idx = x, idx
        self.batch_size = 8192

    def __getitem__(self, i):
        if isinstance(i, slice):
            return np.asarray(self.x[self.idx[i]], dtype=np.float64)
        return np.asarray(self.x[self.idx[i]], dtype=np.float64)

    def __len__(self):
        return len(self.idx)


rng = np.random.default_rng(42)
seqs, labels = [], []
for name, frac in TRAIN:
    x, y = load(name)
    idx = np.arange(len(y))
    if frac < 1:
        idx = np.sort(rng.choice(idx, int(len(idx) * frac), replace=False))
    seqs.append(Seq(x, idx))
    labels.append(y[idx])
    print(name, len(idx), "malveillants", int(y[idx].sum()), flush=True)
ytr = np.concatenate(labels).astype(np.float32)

# Ensemble d'arrêt anticipé : 20 000 lignes tirées des tests, exclues de la mesure finale.
es_x, es_y, holdout = [], [], {}
for name in TESTS[:3]:
    x, y = load(name)
    pick = np.sort(rng.choice(len(y), 7000, replace=False))
    mask = np.ones(len(y), bool)
    mask[pick] = False
    holdout[name] = mask
    es_x.append(np.asarray(x[pick]))
    es_y.append(y[pick])
es_x = np.concatenate(es_x)
es_y = np.concatenate(es_y).astype(np.float32)

T0 = time.time()
def ckpt(env):
    if env.iteration % 25 == 0:
        print("iter", env.iteration, "t", int(time.time() - T0), flush=True)
    if env.iteration % 100 == 99:
        env.model.save_model(OUT + ".ckpt.txt")

params = dict(
    objective="binary",
    learning_rate=0.1,
    num_leaves=64,
    min_data_in_leaf=50,
    feature_fraction=0.4,
    bagging_fraction=0.5,
    bagging_freq=1,
    max_bin=63,
    use_missing=False,
    zero_as_missing=False,
    num_threads=4,
    force_col_wise=True,
    verbose=-1,
    metric=["auc", "binary_logloss"],
)
t = time.time()
dtrain = lgb.Dataset(seqs, label=ytr, params={"max_bin": 63, "use_missing": False, "verbose": -1, "force_col_wise": True}, free_raw_data=True)
dtrain.construct()
print("dataset construit en", int(time.time() - t), "s", flush=True)
dval = lgb.Dataset(es_x, label=es_y, reference=dtrain)
bst = lgb.train(params, dtrain, ROUNDS, valid_sets=[dval], valid_names=["es"],
                callbacks=[lgb.log_evaluation(25), lgb.early_stopping(60), ckpt])
print("entraîné en", int(time.time() - t), "s, arbres", bst.num_trees(), flush=True)
bst.save_model(OUT + ".txt", num_iteration=bst.best_iteration)

# Mesures sur les tests (hors ensemble d'arrêt).
res = {}
allben, allmal = [], []
for name in TESTS:
    x, y = load(name)
    mask = holdout.get(name, np.ones(len(y), bool))
    p = np.concatenate([bst.predict(np.asarray(x[i:i + 50000]), num_iteration=bst.best_iteration) for i in range(0, len(y), 50000)])
    p, yy = p[mask], y[mask]
    np.save(f"{OUT}.{name}.p.npy", p)
    np.save(f"{OUT}.{name}.y.npy", yy)
    res[name] = dict(n=int(len(yy)), malicious=int(yy.sum()))
    if name != "challenge":
        allben.append(p[yy == 0])
    allmal.append((name, p[yy == 1]))
ben = np.concatenate(allben)
out = {"tests": res, "thresholds": {}}
for fpr in [1e-2, 1e-3, 1e-4]:
    thr = float(np.quantile(ben, 1 - fpr))
    row = {"threshold": thr, "fpr_measured": float((ben >= thr).mean())}
    for name, pm in allmal:
        row["tpr_" + name] = float((pm >= thr).mean())
    out["thresholds"][str(fpr)] = row
print(json.dumps(out, indent=1))
json.dump(out, open(OUT + ".metrics.json", "w"), indent=1)
