# vulhub's Craft CMS image (BASE), updated to the release given (4.4.15:
# CVE-2023-41892 fixed; 5.6.17: CVE-2025-32432 fixed).
ARG BASE=4.4.14
FROM vulhub/craftcms:${BASE}
ARG CRAFT=4.4.15
RUN composer require "craftcms/cms:${CRAFT}" --no-interaction --update-with-dependencies --no-scripts 2>&1 | tail -3
