from sklearn.ensemble import IsolationForest
import numpy as np

data = np.array([[50], [60], [55], [90], [95]])

model = IsolationForest(contamination=0.2)

model.fit(data)

test = [[98]]

prediction = model.predict(test)

print(prediction)