<?php
// Seeds the BookStack lab (php artisan tinker): the admin's password, alice
// (a viewer), and a shelf, a book, a chapter, and pages to scan.
use BookStack\Users\Models\User;
use BookStack\Users\Models\Role;
use BookStack\Entities\Models\{Bookshelf, Book, Chapter, Page};
use Illuminate\Support\Facades\Hash;

$admin = User::where('email', 'admin@admin.com')->first();
if ($admin) {
    $admin->email = 'scan@example.com';
    $admin->password = Hash::make('Scan-pass-12345');
    $admin->save();
}
$admin = User::where('email', 'scan@example.com')->first();
if (!User::where('email', 'alice@example.com')->exists()) {
    $alice = User::forceCreate(['name' => 'Alice', 'email' => 'alice@example.com', 'password' => Hash::make('Alice-pass-12345'),
        'email_confirmed' => true, 'slug' => 'alice']);
    $alice->attachRole(Role::getRole('viewer'));
}
auth()->login($admin);
if (!Book::where('slug', 'lab-book')->exists()) {
    $book = new Book(['name' => 'Lab Book', 'description' => 'Seeded for the scan.']);
    $book->slug = 'lab-book';
    $book->forceFill(['created_by' => $admin->id, 'updated_by' => $admin->id, 'owned_by' => $admin->id])->save();
    $book->rebuildPermissions();
    $shelf = new Bookshelf(['name' => 'Lab Shelf', 'description' => 'Seeded shelf.']);
    $shelf->slug = 'lab-shelf';
    $shelf->forceFill(['created_by' => $admin->id, 'updated_by' => $admin->id, 'owned_by' => $admin->id])->save();
    $shelf->books()->attach($book->id, ['order' => 0]);
    $shelf->rebuildPermissions();
    $chapter = new Chapter(['name' => 'Lab Chapter', 'description' => 'Seeded chapter.']);
    $chapter->slug = 'lab-chapter';
    $chapter->book_id = $book->id;
    $chapter->priority = 1;
    $chapter->forceFill(['created_by' => $admin->id, 'updated_by' => $admin->id, 'owned_by' => $admin->id])->save();
    $chapter->rebuildPermissions();
    foreach ([['Lab Page One', 'lab-page-one', $chapter->id], ['Lab Page Two', 'lab-page-two', 0]] as [$name, $slug, $ch]) {
        $page = new Page(['name' => $name]);
        $page->slug = $slug;
        $page->book_id = $book->id;
        $page->chapter_id = $ch;
        $page->priority = 2;
        $page->html = '<p id="bkmrk-1">Seeded content for ' . $name . '.</p>';
        $page->text = 'Seeded content for ' . $name . '.';
        $page->draft = false;
        $page->revision_count = 1;
        $page->forceFill(['created_by' => $admin->id, 'updated_by' => $admin->id, 'owned_by' => $admin->id])->save();
        $page->rebuildPermissions();
    }
}
echo "seeded\n";
