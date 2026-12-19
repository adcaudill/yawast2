# WordPress plugins lab

WordPress 6.4 with plugins whose SQL injections need no account, the
vulnerable releases on one site and the fixed ones on the other, each set
up by wp-cli (`setup.sh`, the plugins' release zips from wordpress.org),
for the generic `inject.sqli`. Nothing links to the inputs, so the product
endpoints catalog (`internal/endpoints/endpoints.yaml`) names each where
the plugin's readme is served.

| Plugin | CVE | Input | Vulnerable (10782) | Fixed (10783) |
|---|---|---|---|---|
| Documentor | CVE-2022-0773 | `admin-ajax.php` `doc_search_results`, `docid` | 1.5.3 | 1.5.4 |
| RSVPMaker | CVE-2022-1453 | `/wp-json/rsvpmaker/v1/sked/1`, `post_id` (the query string's) | 9.2.5 | 9.2.6 |
| Simple Link Directory | CVE-2022-0760 | `admin-ajax.php` `qcopd_upvote_action`, `post_id` | 7.7.1 | 7.7.2 |
| Web Directory Free | CVE-2024-3552 | `admin-ajax.php` `w2dc_get_map_marker_info`, `locations_ids[]` | 1.6.9 | 1.7.0 |
| Personal Dictionary | CVE-2022-1013 | `admin-ajax.php` `ays_pd_ajax` (`ays_pd_game_find_word`), `groupsIds[]` | 1.3.3 | 1.3.4 |
| WP Hotel Booking | CVE-2024-3605 | `/wp-json/wphb/v1/rooms/search-rooms`, `room_type` (in `"..."`) | 2.0.9.2 | 2.1.1 (2.1.0 isn't fixed) |
| Ubigeo de Perú | CVE-2022-0814 | `admin-ajax.php` `rt_ubigeo_load_provincias_address`, `idDepa` | 3.6.3 | 3.6.4 |
| Page View Count | CVE-2022-0434 | `/wp-json/pvc/v1/view/1`, `post_ids` (the query string's) | 2.4.14 | 2.4.15 |
| Asgaros Forum | CVE-2021-24827 | `/forum/`, `subscribe_topic` | 1.15.12 | 1.15.13 |

```sh
docker compose -f test/labs/wordpress-plugins/compose.yaml up -d
docker compose -f test/labs/wordpress-plugins/compose.yaml wait setup-vulnerable setup-fixed
python3 test/labs/wordpress-plugins/validate.py
docker compose -f test/labs/wordpress-plugins/compose.yaml down -v
```

All are time-based. RSVPMaker's and Page View Count's routes allow only
IDs in the path, but a parameter of the same name in the query string
takes its place (WordPress's REST API prefers it), so the catalog gives
it there. Personal Dictionary's value reaches four queries (each sleeps);
`inject.ConfirmDelay` asks for less.

Each finding's fix was found by diffing the two releases. Plugins tried
and dropped, with why: Easy Digital Downloads' CVE-2023-23489 (the search
text sits behind WordPress's quote escaping in the lab), HTML5 Video
Player's CVE-2024-5522 (its table only exists with the paid version),
10Web Map Builder's CVE-2023-0037 (the store locator didn't sleep with a
marker added), MasterStudy LMS' CVE-2024-1512, KiviCare's CVE-2022-0786
(the route fails on PHP 8.1 without a clinic), RSVPMaker's CVE-2022-1768
(through payment updates, not sent), TI WooCommerce Wishlist's
CVE-2022-0412 (WooCommerce 6.0 crashed the lab's sites), and Business
Directory's, WP Visitor Statistics', BadgeOS's, ARPrice's, WP Job
Portal's, RegistrationMagic's and Email Subscribers' (no public input
found in the fix).
