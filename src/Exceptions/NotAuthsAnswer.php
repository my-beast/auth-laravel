<?php

declare(strict_types=1);

namespace MyBeast\Auth\Laravel\Exceptions;

use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Client\Response;

/**
 * Something answered a call to the users API, and it was not Auth: a redirect (never followed), a page of something
 * in front of it (a gate, a captive portal, a host's "moved" page), or JSON of some other thing. Nothing was done
 * and nothing is known - never "deleted", never "nobody there". A request's failure like any other
 * (Illuminate\Http\Client\RequestException): the code that catches a refused call catches this one too.
 */
final class NotAuthsAnswer extends RequestException
{
    public function __construct(Response $response, string $expected)
    {
        parent::__construct($response);

        $this->message = 'This was not Auth\'s answer ('.$expected.' was expected): '.$response->status()
            .' '.mb_substr((string) $response->header('Content-Type'), 0, 60).' '.mb_substr(trim($response->body()), 0, 120);
    }
}
