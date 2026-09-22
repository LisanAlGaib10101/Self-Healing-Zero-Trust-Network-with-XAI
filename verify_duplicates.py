import pandas as pd
import numpy as np

print('Loading dataset...')
df = pd.read_csv('/home/godzilla/Project/ai/data/InSDN dataset files/48_features.csv', low_memory=False)

print(f'Raw row count: {len(df)}')

# Duplicates analysis
exact_duplicates_count = df.duplicated().sum()
print(f'Exact duplicate rows: {exact_duplicates_count}')

# Check if duplicate rows have consistent labels
# We group by all features except 'Label' and see if there are multiple unique labels for the same feature vector
features_only = [col for col in df.columns if col != 'Label']
inconsistent_labels = df.groupby(features_only)['Label'].nunique()
inconsistent_count = (inconsistent_labels > 1).sum()
print(f'Rows with identical features but inconsistent labels: {inconsistent_count}')

# Remove exact duplicates
df_clean = df.drop_duplicates()
print(f'Final row count after dropping exact duplicates: {len(df_clean)}')

# Corrected mapping
label_mapping = {
    0: 'Normal',
    1: 'DDoS',
    2: 'Probe',
    3: 'DoS',
    4: 'Brute Force',
    5: 'Web Attack',
    6: 'Botnet',
    7: 'U2R / Exploitation'
}
df_clean['Label_Name'] = df_clean['Label'].map(label_mapping)
df_clean['Binary_Label'] = (df_clean['Label'] > 0).astype(int)

print('\nClass distribution after duplicate removal (Multi-class):')
print(df_clean['Label_Name'].value_counts())

print('\nClass distribution after duplicate removal (Binary):')
print(df_clean['Binary_Label'].value_counts())

