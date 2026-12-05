<?php

require_once __DIR__ . '/../../resources/require.php';
require_once __DIR__ . '/resources/classes/intsol_provisioning.php';

$domain = new domains();
$domain->session();
$domain->set();

$port = filter_var(
	$_GET['port'] ?? null,
	FILTER_VALIDATE_INT,
	['options' => ['min_range' => 1, 'max_range' => 65535]]
);

if ($port === false) {
	intsol_provisioning::render_error(
		'The phone did not provide a valid local listener port.',
		400
	);
	exit;
}

try {
	$provisioning = new intsol_provisioning();
	$provisioning->start($port);
} catch (\Throwable $e) {
	error_log('OpenID provisioning could not start: ' . $e->getMessage());
	intsol_provisioning::render_error(
		'Provisioning could not be started. Check the server log for details.',
		500
	);
}
