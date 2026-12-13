"""P1 step 0b evidence: corrected CIC-IDS2017 (Liu, Engelen et al., CNS 2022) shortcut test (D23).

Run: cd ml && uv run --extra cu132 python -I scripts/p1_data_review/cicids2017_improved_check.py ../data/raw/cicids2017-improved/CICIDS2017_improved.zip
Relabels "Attempted" flows as benign (the authors' advice), counts labels per day and duplicates, and fits
depth-1/depth-3 decision trees on behaviour-only columns (no IPs, ports, time), overall and per attack type.
"""
import sys, zipfile, numpy as np, pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import balanced_accuracy_score, f1_score, recall_score

ID_COLS = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp"]
z = zipfile.ZipFile(sys.argv[1])
frames = []
for day in ["monday", "tuesday", "wednesday", "thursday", "friday"]:
    with z.open(f"{day}.csv") as f:
        df = pd.read_csv(f, low_memory=False)
    num = df.columns.difference(ID_COLS + ["Label", "Attempted Category"])
    df[num] = df[num].astype("float32")
    df["day"] = day
    frames.append(df.drop(columns=["id", "Flow ID", "Src Port"]))
df = pd.concat(frames, ignore_index=True); del frames
print("rows", len(df))
attempted = df["Attempted Category"] != -1
print("'Attempted' flows relabelled to BENIGN (authors' advice):", int(attempted.sum()))
df.loc[attempted, "Label"] = "BENIGN"
print("\n--- labels per day")
print(pd.crosstab(df.Label, df.day).loc[:, ["monday","tuesday","wednesday","thursday","friday"]].to_string())

feat = [c for c in df.columns if c not in ["Src IP", "Dst IP", "Dst Port", "Timestamp", "Label", "Attempted Category", "day"]]
X = df[feat].replace([np.inf, -np.inf], np.nan).fillna(-1)
y = (df.Label != "BENIGN").astype(int)
print(f"\nattack share {y.mean():.3f}; exact duplicate feature rows: {int(pd.concat([X, y], axis=1).duplicated().sum())}")
src_att = set(df.loc[y == 1, "Src IP"]); print("distinct attack source IPs:", len(src_att), sorted(src_att)[:6])

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=0, stratify=y)
for depth in (1, 3):
    t = DecisionTreeClassifier(max_depth=depth, random_state=0, class_weight="balanced").fit(Xtr, ytr)
    p = t.predict(Xte)
    imp = sorted(zip(t.feature_importances_, feat), reverse=True)
    print(f"depth-{depth} tree, no IPs/ports/time: balanced acc {balanced_accuracy_score(yte, p):.4f}, F1(attack) {f1_score(yte, p):.4f}; uses {[(n, round(float(v), 2)) for v, n in imp if v > 0.01]}")

# per attack class: how well does a depth-3 tree on behaviour-only features catch it (one-vs-benign)?
print("\n--- per attack class, depth-3 tree, recall at that class (one vs benign)")
ben = df.Label == "BENIGN"
for lab, n in df.Label.value_counts().items():
    if lab == "BENIGN" or n < 50: 
        if lab != "BENIGN": print(f"  {lab:40} n={n} (too few)")
        continue
    m = ben | (df.Label == lab)
    Xa, ya = X[m], (df.Label[m] == lab).astype(int)
    Xtr, Xte, ytr, yte = train_test_split(Xa, ya, test_size=0.3, random_state=0, stratify=ya)
    t = DecisionTreeClassifier(max_depth=3, random_state=0, class_weight="balanced").fit(Xtr, ytr)
    p = t.predict(Xte)
    print(f"  {lab:40} n={n:>7}  recall {recall_score(yte, p):.3f}  FPR {((p == 1) & (yte == 0)).sum() / (yte == 0).sum():.4f}")
