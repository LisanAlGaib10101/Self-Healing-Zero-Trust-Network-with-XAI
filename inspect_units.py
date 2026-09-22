import pandas as pd
df = pd.read_csv('/home/godzilla/Project/ai/data/InSDN dataset files/48_features.csv', nrows=5)
print(df[['Flow Duration', 'Flow Byts/s', 'Flow Pkts/s']])
