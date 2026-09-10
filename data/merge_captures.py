import argparse
import sys
from pathlib import Path

import pandas as pd


def main():
    parser = argparse.ArgumentParser(description="Merge custom network captures with original dataset")
    parser.add_argument("--my-benign", required=True, help="Path to your captured BENIGN traffic CSV")
    parser.add_argument("--my-attacks", nargs="+", default=[], help="Paths to your captured attack CSVs")
    parser.add_argument("--old-data", required=True, help="Path to original (or synthetic) training CSV")
    parser.add_argument("--strategy", choices=["replace_benign", "append_all"], default="replace_benign", 
                        help="How to merge data. replace_benign drops old benign rows.")
    parser.add_argument("--out", required=True, help="Path to save the final merged CSV")
    args = parser.parse_args()

    print("[MERGE] Loading datasets...")
    
    # Load old data
    if not Path(args.old_data).exists():
        print(f"[ERROR] Old data file not found: {args.old_data}")
        sys.exit(1)
    
    df_old = pd.read_csv(args.old_data)
    
    # Load my benign
    if not Path(args.my_benign).exists():
        print(f"[ERROR] Your benign file not found: {args.my_benign}")
        sys.exit(1)
    
    df_my_benign = pd.read_csv(args.my_benign)
    
    # Load my attacks
    dfs_attacks = []
    for attack_file in args.my_attacks:
        if Path(attack_file).exists():
            dfs_attacks.append(pd.read_csv(attack_file))
        else:
            print(f"[WARNING] Attack file not found, skipping: {attack_file}")

    print(f"  Old data original rows: {len(df_old)}")
    print(f"  Your benign rows:       {len(df_my_benign)}")
    
    total_attack_rows = sum(len(df) for df in dfs_attacks)
    print(f"  Your attack rows:       {total_attack_rows}")

    # Apply strategy
    if args.strategy == "replace_benign":
        # Keep only attacks from the old dataset
        # Case insensitive check for BENIGN / NORMAL
        is_benign = df_old["label"].astype(str).str.upper().isin(["BENIGN", "NORMAL"])
        df_old_attacks = df_old[~is_benign].copy()
        
        old_attack_count = len(df_old_attacks)
        old_benign_dropped = len(df_old) - old_attack_count
        
        print(f"\n[MERGE] Strategy 'replace_benign' applied:")
        print(f"  Dropped {old_benign_dropped} old benign rows.")
        print(f"  Kept {old_attack_count} old attack rows (universal patterns).")
        
        # Combine everything
        dfs_to_concat = [df_old_attacks, df_my_benign] + dfs_attacks
    else:
        # Append all
        print("\n[MERGE] Strategy 'append_all' applied:")
        dfs_to_concat = [df_old, df_my_benign] + dfs_attacks

    df_final = pd.concat(dfs_to_concat, ignore_index=True)
    
    print(f"\n[MERGE] Final dataset created:")
    print(f"  Total rows: {len(df_final)}")
    
    print("\nLabel distribution:")
    print(df_final["label"].value_counts().to_string())

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    df_final.to_csv(args.out, index=False)
    print(f"\n[MERGE] Saved → {args.out}")
    print("Done! You can now retrain the model on your network's data.")


if __name__ == "__main__":
    main()
