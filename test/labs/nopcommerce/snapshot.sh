#!/bin/sh
# Prints the nopCommerce lab's state, to compare before and after a scan:
# customers (active, deleted, roles), roles, permissions, settings, stores,
# languages, currencies, email accounts, message templates, scheduled
# tasks, the sample catalog (published, deleted, price), topics, plugins;
# counts of what may grow (orders, reviews, carts, addresses).
cd "$(dirname "$0")"
q() { docker compose exec -T postgres psql -U nop -d nop -At -F ' ' -c "$1"; }
echo "## customers"
q "select c.\"Email\", c.\"Active\", c.\"Deleted\", string_agg(r.\"SystemName\", ',' order by r.\"SystemName\") from \"Customer\" c left join \"Customer_CustomerRole_Mapping\" m on m.\"Customer_Id\"=c.\"Id\" left join \"CustomerRole\" r on r.\"Id\"=m.\"CustomerRole_Id\" where c.\"Email\" is not null group by c.\"Id\" order by c.\"Id\""
echo "## roles"
q "select \"Id\", \"Name\", \"Active\", \"IsSystemRole\" from \"CustomerRole\" order by \"Id\""
echo "## permissions"
q "select \"CustomerRole_Id\", count(*) from \"PermissionRecord_Role_Mapping\" group by 1 order by 1"
echo "## settings"
q "select \"Name\", md5(\"Value\") from \"Setting\" order by \"Name\", \"StoreId\""
echo "## stores"
q "select \"Name\", \"Url\", \"SslEnabled\" from \"Store\" order by \"Id\""
echo "## languages"
q "select \"Name\", \"Published\" from \"Language\" order by \"Id\""
echo "## currencies"
q "select \"CurrencyCode\", \"Published\", \"Rate\" from \"Currency\" order by \"Id\""
echo "## email accounts"
q "select \"Email\", \"Host\" from \"EmailAccount\" order by \"Id\""
echo "## message templates"
q "select \"Name\", \"IsActive\", md5(\"Body\") from \"MessageTemplate\" order by \"Id\""
echo "## schedule tasks"
q "select \"Name\", \"Enabled\", \"Seconds\" from \"ScheduleTask\" order by \"Id\""
echo "## catalog"
q "select 'product', \"Id\", \"Name\", \"Published\", \"Deleted\", \"Price\" from \"Product\" where \"Id\"<=47 order by \"Id\""
q "select 'category', \"Id\", \"Name\", \"Published\", \"Deleted\" from \"Category\" order by \"Id\""
echo "## topics"
q "select \"SystemName\", \"Published\", md5(\"Body\") from \"Topic\" order by \"Id\""
echo "## plugins"
docker compose exec -T nop cat /app/App_Data/plugins.json 2>/dev/null | tr ',' '\n' | grep -v '^\s*$' | sort
echo "## counts"
q "select (select count(*) from \"Order\"), (select count(*) from \"ProductReview\"), (select count(*) from \"ShoppingCartItem\"), (select count(*) from \"Address\"), (select count(*) from \"Customer\")"
