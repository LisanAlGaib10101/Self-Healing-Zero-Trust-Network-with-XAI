import pandas as pd
import numpy as np
import glob
import os

files = glob.glob('/home/godzilla/Project/ai/data/InSDN dataset files/**/*.csv', recursive=True)

for file in files:
    print(f'\\n========================================\\nFile: {file}')
    try:
        df = pd.read_csv(file, low_memory=False)
        print(f'Dimensions: {df.shape}')
        print(f'Column Names: {list(df.columns)}')
        print(f'Missing Values: {df.isnull().sum().sum()}')
        
        # Check for infinite values (only in numeric columns)
        numeric_df = df.select_dtypes(include=[np.number])
        inf_count = np.isinf(numeric_df).sum().sum()
        print(f'Infinite Values: {inf_count}')
        
        print(f'Duplicate Rows: {df.duplicated().sum()}')
        
        # Determine label column (usually 'Label' or similar)
        label_col = None
        for col in df.columns:
            if 'label' in col.lower() or 'class' in col.lower():
                label_col = col
                break
        
        if label_col:
            print(f'Label Column: {label_col}')
            print(f'Label Distribution:\\n{df[label_col].value_counts()}')
        else:
            print('Label Column: NOT FOUND')
            
        print('Data Types (top 10):')
        print(df.dtypes.head(10))
    except Exception as e:
        print(f'Error reading {file}: {e}')

