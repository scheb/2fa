<?php

declare(strict_types=1);

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

class ApiController extends AbstractController
{
    #[Route('/api/profile', name: 'api_profile')]
    public function profile(): Response
    {
        $user = $this->getUser();
        if (null === $user) {
            return new Response('Unauthorized', Response::HTTP_UNAUTHORIZED);
        }

        return new Response($user->getUserIdentifier());
    }

    #[Route('/api/public', name: 'api_public')]
    public function publicEndpoint(): Response
    {
        return new Response('Public API endpoint');
    }
}
