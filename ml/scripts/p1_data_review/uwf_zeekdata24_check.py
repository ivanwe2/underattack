"""P1 step 0b evidence: UWF-ZeekData24 shortcut test (D23).

Run: cd ml && uv run --extra cu132 --with pyarrow python -I scripts/p1_data_review/uwf_zeekdata24_check.py ../data/raw/uwf-zeekdata24
Checks IP overlap between classes, top services and ports per class, duplicates, and how well a
depth-1/depth-3 decision tree separates the classes using behaviour-only columns (no IPs, ports, ids, time).
"""
import sys, glob, numpy as np, pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
d = sys.argv[1]
df = pd.concat([pd.read_parquet(f) for f in sorted(glob.glob(f"{d}/parquet/*.parquet"))], ignore_index=True)
df = df[df.label_binary != "Duplicate"]
y = (df.label_binary == "True").astype(int)
att, ben = df[y == 1], df[y == 0]
print(f"attack rows {len(att)}, benign rows {len(ben)}")
for col in ["src_ip_zeek", "dest_ip_zeek"]:
    a, b = set(att[col]), set(ben[col])
    print(f"{col}: {len(a)} distinct in attack, {len(b)} in benign, {len(a & b)} shared")
print("\nattack: top services / dest ports / conn_state")
print(att.service.value_counts().head(5).to_dict(), att.dest_port_zeek.value_counts().head(5).to_dict(), att.conn_state.value_counts().head(5).to_dict())
print("benign: top services / dest ports / conn_state")
print(ben.service.value_counts().head(5).to_dict(), ben.dest_port_zeek.value_counts().head(5).to_dict(), ben.conn_state.value_counts().head(5).to_dict())
print("\nduplicate rows (all non-label, non-id columns equal):",
      int(df.drop(columns=["uid", "community_id", "ts", "datetime"]).duplicated().sum()))

# Shortcut test: a depth-3 tree on behaviour-only columns (no IPs, ports, uid, timestamps), random split.
num = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes", "missed_bytes"]
X = df[num].fillna(-1).copy()
for c in ["proto", "service", "conn_state", "history"]:
    X[c] = df[c].fillna("NA").astype("category").cat.codes
X["local_orig"] = df.local_orig.astype(int); X["local_resp"] = df.local_resp.astype(int)
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=0, stratify=y)
for depth in (1, 3):
    t = DecisionTreeClassifier(max_depth=depth, random_state=0).fit(Xtr, ytr)
    imp = sorted(zip(t.feature_importances_, X.columns), reverse=True)[:3]
    print(f"\ndepth-{depth} tree, behaviour-only features: test accuracy {t.score(Xte, yte):.4f}; top features {[(n, round(v, 3)) for v, n in imp if v > 0]}")
for c in ["local_orig", "local_resp"]:
    print(f"{c} by class:", pd.crosstab(df[c], y).to_dict())
