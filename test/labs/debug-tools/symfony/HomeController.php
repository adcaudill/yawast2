<?php
namespace App\Controller;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

class HomeController
{
    #[Route('/')]
    public function index(): Response
    {
        return new Response('<html><head><title>Shop</title></head><body><h1>Shop</h1></body></html>');
    }
}
