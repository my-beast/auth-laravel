<?php

declare(strict_types=1);

namespace MyBeast\Auth\Laravel\Users;

use Illuminate\Http\Client\Factory as Http;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use MyBeast\Auth\Laravel\Exceptions\NotAuthsAnswer;
use RuntimeException;

/**
 * The users API, from this app's server: the people of its environment, by id (`sub`) or address. Each call takes the
 * project's server secret (MYBEAST_AUTH_SERVER_SECRET); every change is in Auth's audit log as this secret's.
 *
 * Only Auth's own answer counts. A redirect is never followed - where it leads is not Auth - and each call asks for
 * the answer Auth gives it: the person, the count, the 204. Anything else that is no refusal of Auth's throws
 * NotAuthsAnswer, so a page in Auth's place is never a deletion done, a sign-out done or "nobody there". A refusal
 * (a 4xx, a 5xx) throws Illuminate\Http\Client\RequestException, as it always did, and so does NotAuthsAnswer:
 * it is one.
 */
final readonly class UsersClient
{
    public function __construct(
        private Http $http,
        private string $url,
        private string $secret,
        private string $environment,
        private float $timeout,
    ) {}

    /** @return array<string, mixed>|null the person, or null when Auth says nobody has this id */
    public function find(string $sub): ?array
    {
        return $this->personOrNobody($this->request()->get($this->base().'/users/'.rawurlencode($sub)));
    }

    /** @return array<string, mixed>|null the person, or null when Auth says nobody has this address */
    public function findByEmail(string $email): ?array
    {
        return $this->personOrNobody($this->request()->get($this->base().'/users', ['email' => $email]));
    }

    /**
     * A person made with the address and invited (the e-mail goes from Auth unless $send is false).
     *
     * @return array<string, mixed>
     */
    public function invite(string $email, ?string $name = null, bool $send = true): array
    {
        return $this->person($this->request()->post($this->base().'/users', ['email' => $email, 'name' => $name, 'send_invitation' => $send]), 201);
    }

    /** @return array<string, mixed> */
    public function block(string $sub): array
    {
        return $this->person($this->request()->post($this->base().'/users/'.rawurlencode($sub).'/block'), 200);
    }

    /** @return array<string, mixed> */
    public function unblock(string $sub): array
    {
        return $this->person($this->request()->post($this->base().'/users/'.rawurlencode($sub).'/unblock'), 200);
    }

    /** @return int how many devices were signed out */
    public function signOutEverywhere(string $sub): int
    {
        $response = $this->answered($this->request()->post($this->base().'/users/'.rawurlencode($sub).'/sign-out'), 200, 'a count of the devices signed out');
        $count = $response->json('signed_out_devices');

        return is_int($count) ? $count : throw new NotAuthsAnswer($response, 'a count of the devices signed out');
    }

    public function delete(string $sub): void
    {
        $this->answered($this->request()->delete($this->base().'/users/'.rawurlencode($sub)), 204, 'a 204');
    }

    private function request(): PendingRequest
    {
        if ($this->url === '' || $this->secret === '') {
            throw new RuntimeException('Set MYBEAST_AUTH_URL and MYBEAST_AUTH_SERVER_SECRET to use the users API.');
        }

        return $this->http->acceptJson()->asJson()->withToken($this->secret)->withoutRedirecting()->timeout($this->timeout);
    }

    /**
     * "Nobody" is Auth's own word alone: its 404 is JSON with a message. A page with a 404 is something else's,
     * and the person may well be there.
     *
     * @return array<string, mixed>|null
     */
    private function personOrNobody(Response $response): ?array
    {
        if ($response->status() === 404 && is_string($response->json('message'))) {
            return null;
        }

        return $this->person($response, 200);
    }

    /**
     * The person Auth answers with: its id and its address, at the least.
     *
     * @return array<string, mixed>
     */
    private function person(Response $response, int $status): array
    {
        $person = $this->answered($response, $status, 'a person')->json();

        return is_array($person) && is_string($person['id'] ?? null) && is_string($person['email'] ?? null)
            ? $person
            : throw new NotAuthsAnswer($response, 'a person');
    }

    /** Auth's refusal throws as it always did; an answer with any other status than the call's own is not Auth's. */
    private function answered(Response $response, int $status, string $expected): Response
    {
        $response->throw();

        return $response->status() === $status ? $response : throw new NotAuthsAnswer($response, $expected);
    }

    private function base(): string
    {
        return rtrim($this->url, '/').'/api/v1/environments/'.rawurlencode($this->environment);
    }
}
