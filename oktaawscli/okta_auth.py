""" Handles auth to Okta and returns SAML assertion """
# pylint: disable=C0325,R0912,C1801
# Incorporates flow auth code taken from https://github.com/Nike-Inc/gimme-aws-creds
import sys
import re
import time
from codecs import decode
from urllib.parse import parse_qs, urlparse
import requests
from bs4 import BeautifulSoup as bs
from oktaawscli.okta_auth_mfa_base import OktaAuthMfaBase
from oktaawscli.okta_auth_mfa_app import OktaAuthMfaApp
from oktaawscli.version import __version__

class OktaAuth():
    """ Handles auth to Okta and returns SAML assertion """
    def __init__(self, okta_profile, verbose, logger, totp_token,
        okta_auth_config, username, password, verify_ssl=True):

        self.okta_profile = okta_profile
        self.totp_token = totp_token
        self.logger = logger
        self.verbose = verbose
        self.verify_ssl = verify_ssl
        self.factor = okta_auth_config.factor_for(okta_profile)
        self.app_link = okta_auth_config.app_link_for(okta_profile)
        self.okta_auth_config = okta_auth_config
        self.session = None
        self.session_token = ""
        self.session_id = ""
        self.https_base_url = "https://%s" % okta_auth_config.base_url_for(okta_profile)
        self.auth_url = "%s/api/v1/authn" % self.https_base_url

        if username:
            self.username = username
        else:
            self.username = okta_auth_config.username_for(okta_profile)

        if password:
            self.password = password
        else:
            self.password = okta_auth_config.password_for(okta_profile)

    def primary_auth(self):
        """ Performs primary auth against Okta """

        auth_data = {
            "username": self.username,
            "password": self.password
        }
        self.session = requests.Session()
        resp = self.session.post(self.auth_url, json=auth_data)
        resp_json = resp.json()
        self.cookies = resp.cookies
        if 'status' in resp_json:
            if resp_json['status'] == 'MFA_REQUIRED':
                factors_list = resp_json['_embedded']['factors']
                state_token = resp_json['stateToken']
                mfa_base = OktaAuthMfaBase(self.logger, state_token, self.factor, self.totp_token)
                session_token = mfa_base.verify_mfa(factors_list)
            elif resp_json['status'] == 'SUCCESS':
                session_token = resp_json['sessionToken']
            elif resp_json['status'] == 'MFA_ENROLL':
                self.logger.warning("""MFA not enrolled. Cannot continue.
Please enroll an MFA factor in the Okta Web UI first!""")
                sys.exit(2)
            elif resp_json['status'] == 'LOCKED_OUT':
                self.logger.error("""Account is locked. Cannot continue.
Please contact you administrator in order to unlock the account!""")
                sys.exit(1)
        elif resp.status_code != 200:
            self.logger.error(resp_json['errorSummary'])
            sys.exit(1)
        else:
            self.logger.error(resp_json)
            sys.exit(1)


        return session_token


    def get_session(self, session_token):
        """ Gets a session cookie from a session token """
        data = {"sessionToken": session_token}
        resp = self.session.post(
            self.https_base_url + '/api/v1/sessions', json=data).json()
        return resp['id']


    def get_apps(self, session_id):
        """ Gets apps for the user """
        sid = "sid=%s" % session_id
        headers = {'Cookie': sid}
        resp = self.session.get(
            self.https_base_url + '/api/v1/users/me/appLinks',
            headers=headers).json()
        aws_apps = []
        for app in resp:
            if app['appName'] == "amazon_aws":
                aws_apps.append(app)
        if not aws_apps:
            self.logger.error("No AWS apps are available for your user. \
                sys.exiting.")
            sys.exit(1)

        aws_apps = sorted(aws_apps, key=lambda app: app['sortOrder'])
        app_choice = 0 if len(aws_apps) == 1 else None
        if app_choice is None:
            print("Available apps:")
            for index, app in enumerate(aws_apps):
                app_name = app['label']
                print("%d: %s" % (index + 1, app_name))

            app_choice = int(input('Please select AWS app: ')) - 1
        self.logger.debug("Selected app: %s" % aws_apps[app_choice]['label'])
        return aws_apps[app_choice]['label'], aws_apps[app_choice]['linkUrl']


    def get_simple_assertion(self, html):
        soup = bs(html.text, "html.parser")
        for input_tag in soup.find_all('input'):
            if input_tag.get('name') == 'SAMLResponse':
                return input_tag.get('value')

        return None


    def _extract_state_token(self, html_text):
        """Pull Okta stateToken from step-up or branded sign-in HTML."""
        match = re.search(r"var stateToken = '(.*)';", html_text)
        if match:
            return decode(match.group(1), "unicode-escape")
        match = re.search(r'"stateToken"\s*:\s*"([^"]+)"', html_text)
        if match:
            return match.group(1).replace(r'\x2D', '-')
        match = re.search(r"var oktaData = {(.*)};", html_text, re.DOTALL)
        if match:
            okta_data = decode(match.group(1), "unicode-escape")
            match = re.search(r',"stateToken":"(.*?)",', okta_data)
            if match:
                return match.group(1).replace(r'\x2D', '-')
        return None


    def _is_step_up_page(self, html):
        """Detect per-app MFA without relying on the default Okta page title."""
        text = html.text
        url = getattr(html, 'url', '') or ''
        soup = bs(text, "html.parser")
        title = soup.title.string if soup.title and soup.title.string else ""
        if re.match(".* - Extra Verification$", title):
            return True
        if "/login/step-up/" in url or "/login/step-up/" in text:
            return True
        return False


    def _absolute_url(self, location):
        if not location:
            return location
        if location.startswith('http'):
            return location
        return self.https_base_url + location


    def _fetch_app_link(self):
        """Open the AWS app without consuming step-up redirects."""
        url = self.app_link
        redirect_status = (301, 302, 303, 307, 308)
        for _ in range(15):
            resp = self.session.get(url, allow_redirects=False)
            if resp.status_code not in redirect_status:
                return resp, None
            location = self._absolute_url(resp.headers.get('Location', ''))
            if '/login/step-up/' in location:
                query = parse_qs(urlparse(location).query)
                state_token = query.get('stateToken', [None])[0]
                if state_token:
                    if self.verbose:
                        self.logger.debug("Captured step-up stateToken from redirect")
                    return resp, state_token
            url = location
        return self.session.get(self.app_link, allow_redirects=True), None


    def _run_app_step_up(self, state_token):
        self.session.cookies['oktaStateToken'] = state_token
        mfa_app = OktaAuthMfaApp(
            self.logger,
            self.session,
            self.verify_ssl,
            self.auth_url,
            self.factor,
            self.totp_token
        )
        mfa_app.stepup_auth(self.auth_url, state_token)
        resp = self.session.get(self.app_link)
        assertion = self.get_simple_assertion(resp)
        if assertion:
            return assertion
        self.logger.error("SAML assertion not valid after application MFA step-up")
        if self.verbose:
            self.logger.debug("Final URL: %s", getattr(resp, 'url', ''))
        sys.exit(-1)


    def get_mfa_assertion(self, html):
        soup = bs(html.text, "html.parser")
        title = soup.title.string if soup.title and soup.title.string else ""
        url = getattr(html, 'url', '') or ''

        if not self._is_step_up_page(html):
            self.logger.error(f"No Extra Verification. Title was {soup.title}")
            if self.verbose:
                self.logger.debug("Final URL: %s", url)
            return None

        # IDX "Sign In" pages may embed tokens that are not valid for /api/v1/authn step-up.
        if (
            title
            and 'Sign In' in title
            and '/login/step-up/' not in url
            and '/login/step-up/' not in html.text
        ):
            self.logger.error(
                "Okta returned a Sign In page instead of SAML for the AWS app. "
                "Open the AWS app in your browser to confirm access, or use an -otp profile with --token."
            )
            if self.verbose:
                self.logger.debug("Final URL: %s", url)
            return None

        state_token = self._extract_state_token(html.text)
        if not state_token:
            self.logger.error("Step-up page detected but no state token found")
            if self.verbose:
                self.logger.debug("Final URL: %s", getattr(html, 'url', ''))
            return None

        return self._run_app_step_up(state_token)


    def _idx_headers(self):
        return {
            'Accept': 'application/json; okta-version=1.0.0',
            'Content-Type': 'application/json',
            'User-Agent': 'okta-awscli/%s' % __version__,
            'X-Okta-User-Agent-Extended': 'okta-awscli/%s' % __version__,
        }


    def _do_loopback_device_challenge(self, authenticator_challenge):
        """Okta FastPass: talk to Okta Verify on localhost before IDX poll can continue."""
        value = authenticator_challenge.get('value', authenticator_challenge)
        if value.get('challengeMethod') != 'LOOPBACK':
            return False

        challenge_request = value.get('challengeRequest')
        if not challenge_request:
            return False

        bases = []
        if value.get('httpsDomain'):
            bases.append(value['httpsDomain'].rstrip('/'))
        if value.get('domain'):
            bases.append(value['domain'].rstrip('/'))
        ports = value.get('ports') or ['8769']

        for base in bases:
            for port in ports:
                origin = '%s:%s' % (base, port)
                try:
                    requests.get('%s/probe' % origin, timeout=1)
                except requests.RequestException:
                    continue
                try:
                    response = requests.post(
                        '%s/challenge' % origin,
                        json={'challengeRequest': challenge_request},
                        headers={'Content-Type': 'application/json'},
                        timeout=3,
                    )
                    if response.status_code < 500:
                        return True
                except requests.RequestException:
                    continue
        return False


    def _idx_poll_href(self, idx_response):
        remediation = idx_response.get('remediation', {}).get('value', [])
        for item in remediation:
            if item.get('name') in ('device-challenge-poll', 'challenge-poll'):
                return item.get('href')
        return None


    def _idx_remediation_names(self, idx_response):
        return [
            item.get('name')
            for item in idx_response.get('remediation', {}).get('value', [])
        ]


    def _idx_post(self, url, body):
        response = self.session.post(
            url,
            json=body,
            headers=self._idx_headers(),
            verify=self.verify_ssl,
        )
        try:
            return response.json()
        except ValueError:
            self.logger.error('IDX request returned non-JSON (HTTP %s)', response.status_code)
            return None


    def _idx_pick_authenticator(self, remediation_item):
        prefer_google = self.factor == 'GOOGLE'
        prefer_okta = self.factor == 'OKTA'
        fallback = None

        for field in remediation_item.get('value', []):
            if field.get('name') != 'authenticator':
                continue
            for option in field.get('options', []):
                label = (option.get('label') or '').lower()
                form_values = option.get('value', {}).get('form', {}).get('value', [])
                auth_id = None
                methods = []
                for form_value in form_values:
                    if form_value.get('name') == 'id':
                        auth_id = form_value.get('value') or auth_id
                    if form_value.get('name') == 'methodType':
                        methods = [
                            method.get('value')
                            for method in form_value.get('options', [])
                            if method.get('value')
                        ]
                if not auth_id:
                    continue

                is_google = 'google' in label or auth_id in ('google_otp', 'okta_google')
                is_okta = 'okta verify' in label or auth_id == 'okta_verify'
                method_type = None
                if prefer_okta and 'push' in methods:
                    method_type = 'push'
                elif prefer_okta and 'signed_nonce' in methods:
                    method_type = 'signed_nonce'
                elif prefer_google and ('totp' in methods or 'otp' in methods):
                    method_type = 'totp' if 'totp' in methods else methods[0]
                elif methods:
                    method_type = methods[0]

                choice = (auth_id, method_type)
                fallback = fallback or choice
                if prefer_google and is_google:
                    return choice
                if prefer_okta and is_okta:
                    return choice

        return fallback


    def _idx_submit_select_authenticator(self, idx_response, state_handle):
        for item in idx_response.get('remediation', {}).get('value', []):
            if item.get('name') != 'select-authenticator-authenticate':
                continue
            href = item.get('href')
            choice = self._idx_pick_authenticator(item)
            if not href or not choice:
                self.logger.error('No usable MFA authenticator in Okta IDX response')
                return None
            auth_id, method_type = choice
            authenticator = {'id': auth_id}
            if method_type:
                authenticator['methodType'] = method_type
            self.logger.info(
                'Selecting AWS app MFA: %s (%s)',
                auth_id,
                method_type or 'default',
            )
            return self._idx_post(href, {
                'authenticator': authenticator,
                'stateHandle': state_handle,
            })
        return None


    def _idx_submit_totp_challenge(self, idx_response, state_handle):
        if not self.totp_token:
            return None
        for item in idx_response.get('remediation', {}).get('value', []):
            if item.get('name') not in (
                'challenge-authenticator',
                'authenticator-verification-data',
            ):
                continue
            href = item.get('href')
            if not href:
                continue
            return self._idx_post(href, {
                'credentials': {'passcode': self.totp_token},
                'stateHandle': state_handle,
            })
        return None


    def _idx_finish_success(self, idx_response):
        redirect_url = idx_response.get('success', {}).get('href')
        if not redirect_url:
            self.logger.error('IDX success response missing redirect href')
            return None
        saml_page = self.session.get(redirect_url, verify=self.verify_ssl)
        assertion = self.get_simple_assertion(saml_page)
        if assertion:
            return assertion
        self.logger.error('SAML assertion missing after IDX strong auth redirect')
        return None


    def _is_idx_saml_page(self, html):
        url = getattr(html, 'url', '') or ''
        return '/sso/saml' in url or '/idp/idx' in html.text


    def get_idx_saml_assertion(self, html):
        """Okta Identity Engine strong auth for federated apps (per-app MFA via IDX)."""
        if not self._is_idx_saml_page(html):
            return None

        state_token = self._extract_state_token(html.text)
        if not state_token:
            return None

        introspect_url = '%s/idp/idx/introspect' % self.https_base_url
        resp = self.session.post(
            introspect_url,
            json={'stateToken': state_token},
            headers=self._idx_headers(),
            verify=self.verify_ssl,
        )
        try:
            data = resp.json()
        except ValueError:
            self.logger.error('IDX introspect returned non-JSON response')
            return None

        if resp.status_code != 200 or 'stateHandle' not in data:
            summary = data.get('errorSummary', data)
            self.logger.error('IDX introspect failed: %s', summary)
            return None

        poll_interval = 4.0
        for item in data.get('remediation', {}).get('value', []):
            if item.get('refresh'):
                poll_interval = max(float(item['refresh']) / 1000.0, 0.5)
                break

        idx_data = data
        state_handle = data['stateHandle']
        poll_url = self._idx_poll_href(data) or '%s/idp/idx/authenticators/poll' % self.https_base_url
        loopback_attempted = False
        push_announced = False
        select_submitted = False

        for attempt in range(90):
            if idx_data.get('errorCode'):
                self.logger.error(
                    'IDX error: %s (%s)',
                    idx_data.get('errorSummary'),
                    idx_data.get('errorCode'),
                )
                return None

            if 'success' in idx_data:
                return self._idx_finish_success(idx_data)

            remediation_names = self._idx_remediation_names(idx_data)

            if 'select-authenticator-authenticate' in remediation_names and not select_submitted:
                idx_data = self._idx_submit_select_authenticator(idx_data, state_handle)
                if not idx_data:
                    return None
                state_handle = idx_data.get('stateHandle', state_handle)
                select_submitted = True
                loopback_attempted = False
                remediation_names = self._idx_remediation_names(idx_data)
                poll_url = self._idx_poll_href(idx_data) or poll_url
                continue

            if any(
                name in remediation_names
                for name in ('challenge-authenticator', 'authenticator-verification-data')
            ):
                next_data = self._idx_submit_totp_challenge(idx_data, state_handle)
                if next_data:
                    idx_data = next_data
                    state_handle = idx_data.get('stateHandle', state_handle)
                    remediation_names = self._idx_remediation_names(idx_data)
                    poll_url = self._idx_poll_href(idx_data) or poll_url
                    if 'success' in idx_data:
                        return self._idx_finish_success(idx_data)

            if (
                idx_data.get('authenticatorChallenge')
                and 'device-challenge-poll' in remediation_names
                and not loopback_attempted
            ):
                self.logger.info('Completing Okta Verify FastPass (local device challenge)...')
                loopback_ok = self._do_loopback_device_challenge(idx_data['authenticatorChallenge'])
                loopback_attempted = True
                if not loopback_ok:
                    self.logger.warning(
                        'FastPass loopback failed. Open the Okta Verify app on this Mac, '
                        'or use an -otp profile with --token <code>'
                    )

            if not any(
                name in remediation_names
                for name in (
                    'device-challenge-poll',
                    'challenge-poll',
                    'select-authenticator-authenticate',
                )
            ):
                if attempt % 3 == 0 and remediation_names:
                    self.logger.info('Waiting on Okta (%s)...', ', '.join(remediation_names))
                time.sleep(poll_interval)
                continue

            active_poll = any(
                name in remediation_names
                for name in ('device-challenge-poll', 'challenge-poll')
            )
            if 'select-authenticator-authenticate' in remediation_names and not active_poll:
                self.logger.error(
                    'Okta still requires MFA selection but none could be applied. '
                    'Try an -otp profile with --token <google-auth-code>'
                )
                return None

            if 'challenge-poll' in remediation_names and not push_announced:
                self.logger.info(
                    'Approve the Okta Verify prompt (phone or Mac) for AWS access...'
                )
                push_announced = True
            elif attempt % 3 == 0:
                self.logger.info('Waiting on Okta (%s)...', ', '.join(remediation_names))

            if attempt > 0:
                time.sleep(poll_interval)

            poll_url = self._idx_poll_href(idx_data) or poll_url
            idx_data = self._idx_post(poll_url, {'stateHandle': state_handle})
            if not idx_data:
                return None
            state_handle = idx_data.get('stateHandle', state_handle)

            if (
                loopback_attempted
                and 'device-challenge-poll' in self._idx_remediation_names(idx_data)
                and attempt >= 6
            ):
                self.logger.error(
                    'Stuck on FastPass. Use an -otp profile with --token <code>'
                )
                return None

        self.logger.error('Timed out waiting for Okta Verify (IDX poll)')
        return None


    def get_saml_assertion(self, html):
        """ Returns the SAML assertion from HTML """
        assertion = self.get_simple_assertion(html)
        if assertion:
            return assertion
        if self._is_idx_saml_page(html):
            assertion = self.get_idx_saml_assertion(html)
            if not assertion:
                sys.exit(-1)
            return assertion
        assertion = self.get_mfa_assertion(html)
        if not assertion:
            self.logger.error("SAML assertion not valid")
            sys.exit(-1)
        return assertion


    def get_assertion(self):
        """ Main method to get SAML assertion from Okta """
        self.session_token = self.primary_auth()
        self.session_id = self.get_session(self.session_token)
        if not self.app_link:
            app_name, self.app_link = self.get_apps(self.session_id)
            self.okta_auth_config.write_applink_to_profile(self.okta_profile, self.app_link)
        else:
            app_name = None
        self.session.cookies['sid'] = self.session_id
        resp, step_up_token = self._fetch_app_link()
        if step_up_token:
            assertion = self._run_app_step_up(step_up_token)
        else:
            assertion = self.get_saml_assertion(resp)
        return app_name, assertion