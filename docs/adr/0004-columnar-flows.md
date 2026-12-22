# 4. Flows live in validated tables, not one object each
**Decision.** `FlowTable` wraps a data frame and checks its schema on construction. Domain code may use numpy and pandas.
**Why.** Millions of flows make one Python object per flow impractical. No raw dictionaries cross layers.
