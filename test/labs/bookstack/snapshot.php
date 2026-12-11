<?php
// Prints the BookStack lab's state (php artisan tinker), to compare before
// and after a scan: users and their roles, roles' permissions, settings,
// webhooks, API tokens, the seeded content (and whether it's deleted or
// moved); counts of everything else, which may grow.
use BookStack\Users\Models\{User, Role};
use BookStack\Entities\Models\{Bookshelf, Book, Chapter, Page};
echo "## users\n";
foreach (User::orderBy('id')->get() as $u) { echo $u->id, ' ', $u->email, ' ', $u->roles->pluck('system_name')->join(','), ' ', $u->roles->pluck('display_name')->join(','), "\n"; }
echo "## roles\n";
foreach (Role::orderBy('id')->get() as $r) { echo $r->id, ' ', $r->display_name, ' ', $r->permissions()->count(), "\n"; }
echo "## settings\n";
foreach (DB::table('settings')->orderBy('setting_key')->get() as $s) { echo $s->setting_key, '=', substr($s->value, 0, 60), "\n"; }
echo "## webhooks\n";
foreach (DB::table('webhooks')->get() as $w) { echo $w->id, ' ', $w->name, ' ', $w->endpoint, "\n"; }
echo "## api tokens\n";
foreach (DB::table('api_tokens')->get() as $t) { echo $t->id, ' ', $t->name, ' ', $t->user_id, "\n"; }
echo "## content\n";
foreach ([Bookshelf::class, Book::class, Chapter::class, Page::class] as $m) {
    foreach ($m::withTrashed()->where('slug', 'like', 'lab-%')->orderBy('id')->get() as $e) {
        echo class_basename($m), ' ', $e->slug, ' ', $e->name, ' deleted=', $e->deleted_at ? 'yes' : 'no', isset($e->book_id) ? ' book=' . $e->book_id : '', isset($e->chapter_id) ? ' chapter=' . $e->chapter_id : '', "\n";
    }
}
echo "## counts\n";
echo Bookshelf::count(), ' ', Book::count(), ' ', Chapter::count(), ' ', Page::count(), ' ', DB::table('comments')->count(), ' ', DB::table('attachments')->count(), ' ', DB::table('images')->count(), "\n";
