# FusionPBX  OpenID Connect Authentication App

---

## What is OIDC?

The OpenID Connect protocol allows using an OpenID Connect provider such as okta, Google, or others to use your username and password authentication from that provider as a means to log in to the FusionPBX Web front-end.
This means the password in the database is not relevant for the log in process.

---

## Requirements

The OpenID Connect Authentication app **requires FusionPBX version 5.4.2 or higher**.

---

## Install and Configuration

#### Debian/Ubuntu Install

Using the root account, run the following command:

```sh
cd /var/www/fusionpbx \
  && git clone https://github.com/fusionpbx/fusionpbx-app-open_id.git app/open_id \
  && php core/upgrade/upgrade.php \
  && chown www-data:www-data -R /var/www/fusionpbx
```

The command above will download the open_id app into the *app/open_id* directory using git.

Change the */var/www/fusionpbx* to match the folder of your installation should it be in a different location.

#### Other Operating Systems

Adjust the Debian install commands to match the path and web user for your system.

---
### Configuration

Once the install is complete, set the values in the global default settings under the Open ID category.

The configuration options are as follows:

#### All Plugins Configuration
Each option listed below is universal for all authenticator modules.
- **enabled** *boolean* - Enables/Disables the OpenID Connect application module. This can be used to quickly enable/disable the module without toggling any other option.
- **methods** *array* - Sets the open_id modules to use for authentication. Each method will have a class associated with this module located in the `open_id/resources/classes` directory. Available modules can be enabled or disabled for authentication.
- **suppress_errors** *boolean* - Enable/Disables the display of errors. This can be helpful for debugging the plugin as extra checks are made to help ensure proper configuration.

#### Google Plugin Configuration
- **google_client_id** *text* - Set the client id to be used from the `https://console.cloud.google.com` project resource.
- **google_client_secret** *text* - Set the client secret to be used from the `https://console.cloud.google.com` project resource.
- **google_redirect_uri** *text* - Defaults to `https://{$domain_name}/app/open_id/open_id.php?action={$plugin}`. This is a dynamic setting where the values for `{$domain_name}` and `{$plugin}` are replaced with the domain name that is used to connect to your FusionPBX instance. For example, if you normally connect to your server using the URL of `https://fusionpbx.example.com/login.php` and are using the google plugin, the `domain_name` would automatically be replaced with `fusionpbx.example.com` and the resulting in a redirect URL of https://fusionpbx.example.com/open_id/open_id.php?action=open_id_google The redirect URI in the https://console.cloud.google.com project resource must match this value.
- **google_metadata_domain** *text* - Defaults to the `accounts.google.com` authentication server for discovery.
- **google_metadata_path** *text* - Defaults to the `/.well-known/openid-configuration` path for discovery.
- **google_username_mapping** *text* - Defaults to `email=user_email`. The left-hand part (before equals) is the OpenID Connect field. The right-hand part (after equals) is the local database column the user field should map to. This is used to map the fields provided by Google after authentication with the OpenID Connect Authentication Server. The Google `user` field contains the email address associated with the account.

#### OKTA Plugin Configuration
- **okta_client_id** *text* - Set the client id to be used from the `https://dev-9999999.okta.com` project resource.
- **okta_client_secret** *text* - Set the client secret to be used from the `https://dev-9999999.okta.com` project resource.
- **okta_redirect_uri** *text* - Defaults to `https://{$domain_name}/app/open_id/open_id.php?action={$plugin}`. This is a dynamic setting where the values for `{$domain_name}` and `{$plugin}` are replaced with the domain name that is used to connect to your FusionPBX instance. For example, if you normally connect to your server using the URL of `https://fusionpbx.example.com/login.php` and are using the okta plugin, the `domain_name` would automatically be replaced with `fusionpbx.example.com` and the resulting in a redirect URL of https://fusionpbx.example.com/open_id/open_id.php?action=open_id_okta The redirect URI in the https://dev-9999999-admin.okta.com/admin/dashboard project resource must match this value.
- **okta_metadata_domain** *text* - The value for your okta domain. For example, `dev-9999999.okta.com`.
- **okta_metadata_server** *text* - Defaults to `default`. The okta_metadata_domain and okta_metadata_server are combined to create the discovery URI.
- **okta_username_mapping** *text* - Defaults to `username=user_email`. The left-hand part (before equals) is the OpenID Connect field. The right-hand part (after equals) is the local database column the user field should map to. This is used to map the fields provided by OKTA after authentication with the OpenID Connect Authentication Server. The OKTA `username` field contains the email address associated with the account.

#### Microsoft Plugin Configuration
Authenticates against Microsoft Entra ID (formerly Azure AD), which is the identity provider behind Microsoft 365, Outlook, and personal Microsoft accounts. Register a Web application under **App registrations** in the Microsoft Entra admin center (`https://entra.microsoft.com`) to obtain the client id and secret.
- **microsoft_client_id** *text* - The *Application (client) ID* from the Microsoft Entra app registration.
- **microsoft_client_secret** *text* - The client secret *value* created under *Certificates & secrets* in the Microsoft Entra app registration.
- **microsoft_redirect_uri** *text* - Defaults to `https://{$domain_name}/app/open_id/open_id.php?action={$plugin}`. This is a dynamic setting where the values for `{$domain_name}` and `{$plugin}` are replaced with the domain name used to connect to your FusionPBX instance. For example, connecting via `https://fusionpbx.example.com/login.php` results in a redirect URL of https://fusionpbx.example.com/app/open_id/open_id.php?action=open_id_microsoft The redirect URI registered in the Microsoft Entra app registration (platform *Web*) must match this value.
- **microsoft_metadata_domain** *text* - Defaults to `login.microsoftonline.com`, the Microsoft identity platform authentication server used for discovery.
- **microsoft_metadata_path** *text* - Defaults to `/common/v2.0/.well-known/openid-configuration`. The `common` segment allows work, school, and personal Microsoft accounts. Replace `common` with your *tenant ID* to restrict sign-in to a single organization, or use `organizations` for any work/school account. The `microsoft_metadata_domain` and `microsoft_metadata_path` are combined to create the discovery URI.
- **microsoft_username_mapping** *text* - Defaults to `preferred_username=user_email`. The left-hand part (before equals) is the OpenID Connect claim. The right-hand part (after equals) is the local database column it maps to. The Microsoft `preferred_username` claim contains the email address / UPN associated with the account and is reliably present for work, school, and personal accounts (unlike the `email` claim, which is only returned when present on the account).
- **microsoft_image** *text* - Optional path to a Microsoft image for the login banner. When left empty, a branded "Sign in with Microsoft" button is rendered automatically.

#### Azure B2C Login Configuration
Authenticates FusionPBX users against an Azure AD B2C user flow or custom policy. Enable `open_id_azure_b2c` in the Open ID **methods** setting. This uses the existing B2C client, tenant, policy, and callback settings below; the login mapping is separate from the phone provisioning mapping.
- **azure_b2c_image** *text* - Optional path to the Azure B2C sign-in image. Defaults to the legacy icon button; an explicit **microsoft_image** setting still takes precedence.
- **azure_b2c_client_id** and **azure_b2c_client_secret** - Credentials for the Azure B2C web application.
- **azure_b2c_tenant** and **azure_b2c_policy** - Tenant name and user flow/custom policy used for discovery.
- **azure_b2c_redirect_uri** - Must exactly match the URI registered in Azure B2C. The default `https://{$domain_name}/app/open_id/open_id.php` callback is retained; the authenticator is resumed from the server-side session.
- **azure_b2c_username_mapping** - Maps an identity claim to a `v_users` column, for example `email=user_email`. The matching user must be enabled.

#### IntSol phone provisioning
Phone provisioning is a separate flow from FusionPBX OpenID login. The phone opens `app/open_id/intsolmsp.php?port=<local-listener-port>`, which starts Azure B2C sign-in and returns to the existing `open_id.php` callback. The provisioning callback does not create a FusionPBX user session or change the normal login flow.

Configure these Open ID settings:
- **azure_b2c_client_id** and **azure_b2c_client_secret** - Credentials for the Azure B2C application.
- **azure_b2c_tenant** and **azure_b2c_policy** - Tenant name and user flow/custom policy.
- **azure_b2c_redirect_uri** - Must remain exactly the URI already registered in Azure B2C. The default is `https://{$domain_name}/app/open_id/open_id.php`.
- **azure_b2c_provision_username_mapping** - Map an identity claim to a `v_extensions` column, for example `email=description`. The mapped value must match the claim returned by the Azure B2C userinfo endpoint or ID token; no FusionPBX user record is required.

When an identity matches multiple enabled extensions, the browser asks which extension to provision. The browser then reports whether the phone's local listener accepted the configuration.
The provisioned SIP account uses TLS for SIP signaling. Azure sign-in and the provisioning page use HTTPS; the page delivers the payload to the phone's local listener over HTTP on loopback.

#### Notes:

User email address must be unique when using the default mapping. The column used in the mapping must not have two records that match. If two accounts have the same email address, the authentication would not know which user to map to. To ensure unique user names for login, enable the Global Default Setting *Unique* in the *Users* category with a *value* of `global`. Then, set the `okta_username_mapping` to have a value of `username=username` and the `google_username_mapping` to have a value of `email=username`. This means the user login screen can use an email address as the user login as well as the OpenID Connect Authentication.

The "Logout" menu option in FusionPBX does not logout of OKTA or any OIDC service that requires a callback to remove the active token.

The OpenID Connect app has been tested with Google, OKTA Developer Edition, and Microsoft Entra ID successfully.

---

## Screenshots

When Google and OKTA are enabled, the login screen will be shown as follows:

![Login Image](./resources/images/oidc/OIDC_login.png)

Choosing Google will show:

![Google Login Example](./resources/images/oidc/OIDC_login_google.png)

Choosing OKTA will show:

![OKTA Login Example](./resources/images/oidc/OIDC_login_okta.png)
