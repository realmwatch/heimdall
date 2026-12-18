-- Release dates (docs/inventory.md): when each version of a runtime came
-- out, so /inventory and the host page can say how new a host's version
-- is and whether a newer one is out.
--
-- eol_cycles.latest_date: when endoflife.date's latest release in the
-- cycle came out (NULL when it doesn't say).
ALTER TABLE eol_cycles ADD COLUMN latest_date TEXT;

-- release_dates: one row per upstream release, from the project's own
-- list (php.net, nodejs.org, python.org), replaced per product on each
-- sync. Pre-releases aren't kept.
CREATE TABLE release_dates (
    product  TEXT NOT NULL, -- endoflife.date product slug: php, nodejs, python
    version  TEXT NOT NULL, -- upstream version, e.g. "8.3.14"
    released TEXT NOT NULL, -- YYYY-MM-DD
    PRIMARY KEY (product, version)
) STRICT, WITHOUT ROWID;
