const form = document.querySelector('#login-form');
const message = document.querySelector('#message');

form.addEventListener('submit', async event => {
  event.preventDefault();
  message.textContent = 'Authenticating…';
  const password = document.querySelector('#password').value;
  try {
    const response = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Login failed.');
    location.href = data.redirect || '/admin';
  } catch (error) {
    message.textContent = error.message;
  }
});
