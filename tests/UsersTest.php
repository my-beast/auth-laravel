<?php

declare(strict_types=1);

namespace MyBeast\Auth\Laravel\Tests;

use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;
use MyBeast\Auth\Laravel\Facades\MyBeastAuth;
use MyBeast\Auth\Laravel\Users\UsersClient;
use Throwable;

/**
 * The users API from the host's server (MyBeastAuth::users()): each call reads Auth's own answer and nothing else's.
 * A redirect is never followed, and a page that answers in Auth's place - a gate in front of it, a captive portal, a
 * host's "moved" page - is never a deletion done, a sign-out done or a person who is not there.
 */
final class UsersTest extends TestCase
{
    private const BASE = 'https://auth.test/api/v1/environments/production/users';

    /** A person as Auth presents one. */
    private const PAT = [
        'id' => '01a17862-0000-7000-8000-000000000001',
        'email' => 'pat@example.test',
        'email_verified' => true,
        'name' => 'Pat',
        'status' => 'active',
        'two_factor' => false,
        'methods' => ['password'],
        'created_at' => '2026-12-01T10:00:00+00:00',
        'last_sign_in_at' => null,
    ];

    public function test_each_call_reads_auth_s_own_answer(): void
    {
        // What Auth answers, call by call (its UsersController).
        $users = $this->auth(function (Request $request) {
            $path = substr($request->url(), strlen(self::BASE));

            return match (true) {
                $request->method() === 'GET' && $path === '/'.self::PAT['id'] => Http::response(self::PAT),
                $request->method() === 'GET' && $path === '?email=pat%40example.test' => Http::response(self::PAT),
                $request->method() === 'GET' => Http::response(['message' => 'No such person.'], 404),
                $request->method() === 'POST' && $path === '' => Http::response([...self::PAT, 'status' => 'invited'], 201),
                $request->method() === 'POST' && str_ends_with($path, '/block') => Http::response([...self::PAT, 'status' => 'blocked']),
                $request->method() === 'POST' && str_ends_with($path, '/unblock') => Http::response(self::PAT),
                $request->method() === 'POST' && str_ends_with($path, '/sign-out') => Http::response(['signed_out_devices' => 3]),
                $request->method() === 'DELETE' => Http::response(null, 204),
                default => Http::response(['message' => 'Not found.'], 404),
            };
        });

        $this->assertSame('pat@example.test', $users->find(self::PAT['id'])['email']);
        $this->assertSame(self::PAT['id'], $users->findByEmail('pat@example.test')['id']);
        $this->assertNull($users->find('01a17862-0000-7000-8000-00000000ffff'), 'Auth itself says nobody has this id.');
        $this->assertNull($users->findByEmail('nobody@example.test'));
        $this->assertSame('invited', $users->invite('pat@example.test', 'Pat')['status']);
        $this->assertSame('blocked', $users->block(self::PAT['id'])['status']);
        $this->assertSame('active', $users->unblock(self::PAT['id'])['status']);
        $this->assertSame(3, $users->signOutEverywhere(self::PAT['id']));
        $users->delete(self::PAT['id']);

        Http::assertSent(fn (Request $request): bool => $request->method() === 'DELETE' && $request->url() === self::BASE.'/'.self::PAT['id'] && $request->hasHeader('Authorization', 'Bearer sk_abc.def'));
    }

    public function test_an_answer_that_is_not_auth_s_is_never_taken_for_done(): void
    {
        $answer = null;
        $followed = [];
        $users = $this->auth(function (Request $request, array $options) use (&$answer, &$followed) {
            $followed[] = $options['allow_redirects'] ?? 'followed';

            return $answer();
        });

        foreach ([
            // A gate in front of Auth sends a stranger elsewhere; where that leads answers 200 to anything.
            'a redirect' => fn () => Http::response('', 302, ['Location' => 'https://elsewhere.example.test/']),
            // A page that answers in Auth's stead: a captive portal, a host's "moved" page.
            'a page in its stead' => fn () => Http::response('<html>Welcome</html>', 200, ['Content-Type' => 'text/html']),
            'a yes of something else' => fn () => Http::response(['ok' => true], 200),
            // The same with the status a call waits for.
            'an empty yes' => fn () => Http::response('', 204),
            'a made page' => fn () => Http::response('<html>Created</html>', 201, ['Content-Type' => 'text/html']),
        ] as $case => $answer) {
            foreach ([
                'find' => fn () => $users->find(self::PAT['id']),
                'findByEmail' => fn () => $users->findByEmail('pat@example.test'),
                'invite' => fn () => $users->invite('pat@example.test'),
                'block' => fn () => $users->block(self::PAT['id']),
                'unblock' => fn () => $users->unblock(self::PAT['id']),
                'signOutEverywhere' => fn () => $users->signOutEverywhere(self::PAT['id']),
                'delete' => fn () => $users->delete(self::PAT['id']),
            ] as $call => $make) {
                // The one call an empty 204 does answer.
                if ($case === 'an empty yes' && $call === 'delete') {
                    continue;
                }

                try {
                    $got = $make();
                    $this->fail("{$call}() took {$case} for Auth's answer: ".json_encode($got));
                } catch (RequestException $e) {
                    $this->assertStringContainsString('not Auth\'s answer', $e->getMessage(), "{$call}() behind {$case}");
                } catch (Throwable $e) {
                    $this->fail("{$call}() behind {$case} failed as no call should: ".$e::class.': '.$e->getMessage());
                }
            }
        }

        $this->assertSame([false], array_values(array_unique($followed, SORT_REGULAR)), 'A redirect is never followed: where it leads is not Auth.');
    }

    public function test_nobody_is_auth_s_own_word_only(): void
    {
        // Auth says so, in its own words.
        $users = $this->auth(fn () => Http::response(['message' => 'No one with this e-mail.'], 404));
        $this->assertNull($users->findByEmail('nobody@example.test'));
        $this->assertNull($users->find(self::PAT['id']));

        // A page with a 404 is something else's: the person may well be there.
        $users = $this->auth(fn () => Http::response('<html>Not Found</html>', 404, ['Content-Type' => 'text/html']));

        foreach ([fn () => $users->find(self::PAT['id']), fn () => $users->findByEmail('pat@example.test')] as $find) {
            try {
                $find();
                $this->fail('A page with a 404 was read as "nobody".');
            } catch (RequestException $e) {
                $this->assertSame(404, $e->response->status());
            }
        }
    }

    public function test_what_auth_refuses_is_thrown_as_before(): void
    {
        $users = $this->auth(fn () => Http::response(['message' => 'The address is taken.'], 422));

        try {
            $users->invite('pat@example.test');
            $this->fail('A refusal was taken for an invitation.');
        } catch (RequestException $e) {
            $this->assertSame(422, $e->response->status());
            $this->assertStringNotContainsString('not Auth\'s answer', $e->getMessage());
        }
    }

    /** Auth answers as $answer says, in place of the test case's own stand-in; the client is made after it. */
    private function auth(callable $answer): UsersClient
    {
        Http::swap(new Factory($this->app['events']));
        Http::fake($answer);

        return MyBeastAuth::users();
    }
}
