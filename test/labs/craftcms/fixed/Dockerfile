# vulhub's Craft CMS 4.4.14 image, updated to the release given (4.4.15:
# CVE-2023-41892 fixed).
FROM vulhub/craftcms:4.4.14
ARG CRAFT=4.4.15
RUN composer require "craftcms/cms:${CRAFT}" --no-interaction --update-with-dependencies --no-scripts 2>&1 | tail -3
