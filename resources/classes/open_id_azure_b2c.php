<?php

/*
 * FusionPBX
 * Version: MPL 1.1
 *
 * The contents of this file are subject to the Mozilla Public License Version
 * 1.1 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * The contents of this file are distributed in the hope that it will be
 * useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 *
 * Copyright (C) 2008-2026 Teluu Inc.
 */

/**
 * Authenticate FusionPBX users against an Azure AD B2C user flow or policy.
 */
class open_id_azure_b2c extends open_id_microsoft {

	private $issuer;

	public function __construct(string $scope = "openid email profile") {
		global $settings;

		if (!($settings instanceof settings)) {
			$settings = new settings([
				'database' => database::new(),
				'domain_uuid' => $_SESSION['domain_uuid'] ?? '',
				'user_uuid' => $_SESSION['user_uuid'] ?? '',
			]);
		}

		$this->suppress_errors = $settings->get('open_id', 'suppress_errors', true);
		$this->client_id = $this->get_setting($settings, 'azure_b2c_client_id');
		$this->client_secret = $this->get_setting($settings, 'azure_b2c_client_secret');
		$this->redirect_uri = $this->get_setting($settings, 'azure_b2c_redirect_uri');

		if ($this->client_id === '' || $this->client_secret === '') {
			throw new \InvalidArgumentException(
				'Azure B2C client ID and client secret must be configured.'
			);
		}

		if (str_contains($this->redirect_uri, '{$domain_name}')) {
			$host = $_SERVER['HTTP_HOST'] ?? '';
			if ($host === '') {
				throw new \InvalidArgumentException(
					'The Azure B2C redirect URI requires a domain name.'
				);
			}
			$this->redirect_uri = str_replace('{$domain_name}', $host, $this->redirect_uri);
		}
		$this->redirect_uri = str_replace('{$plugin}', self::class, $this->redirect_uri);
		if (!$this->is_https_url($this->redirect_uri)) {
			throw new \InvalidArgumentException(
				'The Azure B2C redirect URI must be an HTTPS URL.'
			);
		}

		$mapping = $this->get_setting($settings, 'azure_b2c_username_mapping');
		if (!str_contains($mapping, '=')) {
			throw new \InvalidArgumentException(
				'azure_b2c_username_mapping must map an OIDC claim to a users table column.'
			);
		}
		[$claim_name, $table_field] = explode('=', $mapping, 2);
		$this->microsoft_field = trim($claim_name);
		$this->table_field = trim($table_field);
		if ($this->microsoft_field === '' || $this->table_field === ''
				|| !database::is_valid_identifier($this->table_field)) {
			throw new \InvalidArgumentException(
				'azure_b2c_username_mapping contains an invalid claim or users table column.'
			);
		}
		if (!$this->suppress_errors && !$settings->database()->column_exists(
				database::TABLE_PREFIX . 'users',
				$this->table_field
		)) {
			throw new \InvalidArgumentException(
				'The Azure B2C username mapping column does not exist in the users table.'
			);
		}

		$tenant = $this->get_setting($settings, 'azure_b2c_tenant');
		$policy = $this->get_setting($settings, 'azure_b2c_policy');
		if (!preg_match('/^[A-Za-z0-9-]+$/', $tenant)
				|| !preg_match('/^[A-Za-z0-9._-]+$/', $policy)) {
			throw new \InvalidArgumentException(
				'Azure B2C tenant and policy must be configured with valid names.'
			);
		}

		$this->discovery_url = 'https://' . $tenant . '.b2clogin.com/'
			. $tenant . '.onmicrosoft.com/' . rawurlencode($policy)
			. '/v2.0/.well-known/openid-configuration';
		$this->scope = $scope;
	}

	public function authenticate(): array {
		$is_callback = isset($_GET['code']) || isset($_GET['error']);

		if ($is_callback) {
			$state = $_GET['state'] ?? null;
			$expected_state = $_SESSION['open_id_state'] ?? null;
			if (!is_string($state) || !is_string($expected_state)
					|| $expected_state === '' || !hash_equals($expected_state, $state)) {
				$this->clear_auth_state();
				error_log('Azure B2C login returned an invalid state value.');
				return ['authorized' => false];
			}

			if (isset($_GET['error'])) {
				$this->clear_auth_state();
				return ['authorized' => false];
			}

			if (!is_string($_GET['code']) || $_GET['code'] === '') {
				$this->clear_auth_state();
				error_log('Azure B2C login returned an invalid authorization code.');
				return ['authorized' => false];
			}
		} else {
			$_SESSION['open_id_action'] = self::class;
		}

		try {
			$result = parent::authenticate();
		} catch (\Throwable $e) {
			$this->clear_auth_state();
			error_log('Azure B2C login failed: ' . $e->getMessage());
			if (!$this->suppress_errors) {
				throw $e;
			}
			return ['authorized' => false];
		}

		if ($is_callback) {
			$this->clear_auth_state();
		}
		if (!empty($result['authorized'])) {
			$result['plugin'] = self::class;
		}

		return $result;
	}

	protected function load_discovery() {
		$curl = curl_init($this->discovery_url);
		if ($curl === false) {
			throw new \RuntimeException('Unable to initialize Azure B2C discovery.');
		}

		curl_setopt_array($curl, [
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 10,
			CURLOPT_TIMEOUT => 20,
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
		]);
		$response = curl_exec($curl);
		$status = (int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
		$error = curl_error($curl);
		curl_close($curl);

		if ($response === false) {
			throw new \RuntimeException('Azure B2C discovery failed: ' . $error);
		}
		if ($status < 200 || $status >= 300) {
			throw new \RuntimeException(
				'Azure B2C discovery returned HTTP ' . $status . '.'
			);
		}

		$metadata = json_decode($response, true);
		if (!is_array($metadata)) {
			throw new \RuntimeException('Azure B2C discovery returned invalid JSON.');
		}
		foreach (['authorization_endpoint', 'token_endpoint', 'issuer'] as $name) {
			if (!is_string($metadata[$name] ?? null)
					|| !$this->is_https_url($metadata[$name])) {
				throw new \RuntimeException(
					'Azure B2C discovery returned an invalid HTTPS ' . $name . '.'
				);
			}
		}
		if (!empty($metadata['userinfo_endpoint'])
				&& (!$this->is_https_url($metadata['userinfo_endpoint']))) {
			throw new \RuntimeException(
				'Azure B2C discovery returned an invalid HTTPS userinfo_endpoint.'
			);
		}

		$this->auth_endpoint = $metadata['authorization_endpoint'];
		$this->token_endpoint = $metadata['token_endpoint'];
		$this->userinfo_endpoint = $metadata['userinfo_endpoint'] ?? '';
		$this->end_session_endpoint = $metadata['end_session_endpoint'] ?? '';
		$this->issuer = $metadata['issuer'];
	}

	public function get_authorization_url(): string {
		$state = $_SESSION['open_id_state'] ?? '';
		$verifier = $_SESSION['open_id_code_verifier'] ?? '';
		if (!is_string($state) || $state === ''
				|| !is_string($verifier) || $verifier === '') {
			throw new \RuntimeException('Azure B2C login state is unavailable.');
		}

		$nonce = bin2hex(random_bytes(32));
		$_SESSION['open_id_nonce'] = $nonce;
		$this->state = $state;
		$challenge = rtrim(strtr(
			base64_encode(hash('sha256', $verifier, true)),
			'+/',
			'-_'
		), '=');

		$params = [
			'client_id' => $this->client_id,
			'redirect_uri' => $this->redirect_uri,
			'response_type' => 'code',
			'response_mode' => 'query',
			'scope' => $this->scope,
			'state' => $state,
			'nonce' => $nonce,
			'code_challenge' => $challenge,
			'code_challenge_method' => 'S256',
		];

		return $this->auth_endpoint . '?'
			. http_build_query($params, '', '&', PHP_QUERY_RFC3986);
	}

	public function exchange_code_for_token(string $code): ?array {
		$verifier = $_SESSION['open_id_code_verifier'] ?? '';
		if (!is_string($verifier) || $verifier === '') {
			throw new \RuntimeException('Azure B2C code verifier is unavailable.');
		}

		$curl = curl_init($this->token_endpoint);
		if ($curl === false) {
			throw new \RuntimeException('Unable to initialize Azure B2C token exchange.');
		}
		curl_setopt_array($curl, [
			CURLOPT_POST => true,
			CURLOPT_POSTFIELDS => http_build_query([
				'grant_type' => 'authorization_code',
				'client_id' => $this->client_id,
				'client_secret' => $this->client_secret,
				'code' => $code,
				'redirect_uri' => $this->redirect_uri,
				'code_verifier' => $verifier,
				'scope' => $this->scope,
			], '', '&', PHP_QUERY_RFC3986),
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 10,
			CURLOPT_TIMEOUT => 20,
			CURLOPT_HTTPHEADER => [
				'Accept: application/json',
				'Content-Type: application/x-www-form-urlencoded',
			],
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
		]);
		$response = curl_exec($curl);
		$status = (int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
		$error = curl_error($curl);
		curl_close($curl);

		if ($response === false) {
			throw new \RuntimeException('Azure B2C token exchange failed: ' . $error);
		}
		if ($status < 200 || $status >= 300) {
			throw new \RuntimeException(
				'Azure B2C token exchange returned HTTP ' . $status . '.'
			);
		}

		$tokens = json_decode($response, true);
		if (!is_array($tokens) || !is_string($tokens['id_token'] ?? null)) {
			throw new \RuntimeException(
				'Azure B2C token response did not contain an ID token.'
			);
		}

		return $tokens;
	}

	protected function decode_id_token(string $id_token): array {
		$parts = explode('.', $id_token);
		if (count($parts) !== 3) {
			throw new \RuntimeException('Azure B2C returned an invalid ID token.');
		}

		$payload = strtr($parts[1], '-_', '+/');
		$padding = strlen($payload) % 4;
		if ($padding > 0) {
			$payload .= str_repeat('=', 4 - $padding);
		}
		$decoded = base64_decode($payload, true);
		$claims = $decoded === false ? null : json_decode($decoded, true);
		if (!is_array($claims)) {
			throw new \RuntimeException('Azure B2C returned an invalid ID token.');
		}

		$nonce = $_SESSION['open_id_nonce'] ?? '';
		if (!is_string($nonce) || $nonce === ''
				|| !is_string($claims['nonce'] ?? null)
				|| !hash_equals($nonce, $claims['nonce'])) {
			throw new \RuntimeException('Azure B2C ID token nonce validation failed.');
		}

		$audiences = $claims['aud'] ?? [];
		if (is_string($audiences)) {
			$audiences = [$audiences];
		}
		if (!is_array($audiences) || !in_array($this->client_id, $audiences, true)
				|| (count($audiences) > 1
					&& ($claims['azp'] ?? '') !== $this->client_id)) {
			throw new \RuntimeException('Azure B2C ID token audience validation failed.');
		}

		if (!is_string($claims['iss'] ?? null)
				|| rtrim($claims['iss'], '/') !== rtrim($this->issuer, '/')) {
			throw new \RuntimeException('Azure B2C ID token issuer validation failed.');
		}
		if (!is_numeric($claims['exp'] ?? null) || (int)$claims['exp'] < time()) {
			throw new \RuntimeException('Azure B2C ID token has expired.');
		}
		if (isset($claims['nbf']) && (!is_numeric($claims['nbf'])
				|| (int)$claims['nbf'] > time() + 60)) {
			throw new \RuntimeException('Azure B2C ID token is not yet valid.');
		}

		return $claims;
	}

	public static function get_banner_image(settings $settings): string {
		$banner = $settings->get('open_id', 'microsoft_image', '');
		if (!is_string($banner) || $banner === '') {
			$banner = $settings->get('open_id', 'azure_b2c_image', '');
		}
		if (is_string($banner) && $banner !== '' && is_file($banner)
				&& @getimagesize($banner) !== false) {
			$data = file_get_contents($banner);
			if ($data !== false) {
				$data = base64_encode($data);
				return "<img src='data:image/png;base64,$data' alt='Sign-in Using Microsoft'/>";
			}
		}

		return 'Sign-in Using Microsoft';
	}

	private function get_setting(settings $settings, string $name): string {
		$value = $settings->get('open_id', $name, '');
		return is_string($value) ? trim($value) : '';
	}

	private function is_https_url(string $url): bool {
		$parts = parse_url($url);
		return is_array($parts)
			&& strtolower($parts['scheme'] ?? '') === 'https'
			&& !empty($parts['host']);
	}

	private function clear_auth_state(): void {
		unset(
			$_SESSION['open_id_action'],
			$_SESSION['open_id_state'],
			$_SESSION['open_id_code_verifier'],
			$_SESSION['open_id_nonce'],
			$_SESSION['open_id_authorize']
		);
	}
}
