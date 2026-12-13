// Add after running the documented before/after lookup experiment.
CREATE INDEX package_normalized_name IF NOT EXISTS
FOR (n:Package) ON (n.normalizedName);
