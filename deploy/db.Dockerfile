# Preserve the pinned PostgreSQL release while applying fixes from its Alpine release repositories.
FROM postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b
RUN apk upgrade --no-cache
