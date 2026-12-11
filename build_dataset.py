import pandas as pd
import numpy as np
import os

# Configuration
FRACTION = 0.05  
OUTPUT_FILE = 'deep_defender_training_data.csv'

target_files = [
    '02-15-2018.csv', # DoS Attacks 
    '02-22-2018.csv', # Web Attacks 
    '02-20-2018.csv'  # Massive DDoS
]

print(f"[*] Targeting {len(target_files)} specific attack files.")
print("[*] Starting extraction and sampling process...\n")

first_file = True
master_columns = None # 🟢 FIX: To store the official 80-column structure

for file in target_files:
    if not os.path.exists(file):
        print(f"[!] ERROR: {file} not found in this directory. Skipping.")
        continue
        
    print(f"[>] Processing: {file}")
    
    try:
        chunk_iter = pd.read_csv(file, chunksize=100000, low_memory=False)
        
        for chunk in chunk_iter:
            chunk.replace([np.inf, -np.inf], np.nan, inplace=True)
            chunk.dropna(inplace=True)
            
            # 🟢 FIX: The Column Aligner
            if first_file:
                # Save the exact 80 columns from the very first chunk
                master_columns = chunk.columns.tolist()
            else:
                # Force all other chunks to match the master columns exactly
                chunk = chunk.reindex(columns=master_columns, fill_value=0)
            
            sampled_chunk = chunk.sample(frac=FRACTION, random_state=42)
            
            mode = 'w' if first_file else 'a'
            header = first_file
            
            sampled_chunk.to_csv(OUTPUT_FILE, mode=mode, header=header, index=False)
            first_file = False
            
    except Exception as e:
        print(f"[!] Error processing {file}: {e}")

print(f"\n[+] Success! Cleaned and aligned dataset saved as: {OUTPUT_FILE}")