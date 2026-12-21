using System;
using System.Data.SqlClient;
using System.Drawing;
using System.Windows.Forms;
using Cybersecure.Services;

namespace Cybersecure
{
    public partial class LoginForm : Form
    {
        public bool IsAuthenticated { get; private set; } = false;
        public string LoggedInRole { get; private set; } = string.Empty;
        public string LoggedInPermissions { get; private set; } = string.Empty;
        public bool IsFirstLogin { get; private set; } = false;
        public int LoggedInUserId { get; private set; } = 0;

        private string connectionString = @"Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;";

        private readonly memoryCaptcha captcha = new memoryCaptcha();
        private readonly PictureBox pictureCaptcha = new PictureBox();
        private readonly Button btnShowCode = new Button();
        private readonly TextBox txtCaptcha = new TextBox();
        private readonly TextBox txtWebsite = new TextBox();
        private readonly Timer hideTimer = new Timer { Interval = 3000 };
        private readonly Timer lockoutTimer = new Timer { Interval = 1000 };
        private string lockedUsername = string.Empty;

        public LoginForm()
        {
            InitializeComponent();
            txtPassword.UseSystemPasswordChar = true;
            initProtections();
        }

        private void initProtections()
        {
            pictureCaptcha.Location = new Point(txtPassword.Left, txtPassword.Bottom + 10);
            pictureCaptcha.Size = new Size(txtPassword.Width, 50);
            pictureCaptcha.BorderStyle = BorderStyle.FixedSingle;

            btnShowCode.Location = new Point(txtPassword.Left, pictureCaptcha.Bottom + 5);
            btnShowCode.Size = new Size(txtPassword.Width, 28);
            btnShowCode.Text = "Pokaż kod (3 s)";
            btnShowCode.TabIndex = 2;
            btnShowCode.Click += btnShowCode_Click;

            txtCaptcha.Name = "txtCaptcha";
            txtCaptcha.Location = new Point(txtPassword.Left, btnShowCode.Bottom + 5);
            txtCaptcha.Width = txtPassword.Width;
            txtCaptcha.TabIndex = 3;
            txtCaptcha.Enabled = false;
            btnShowCode.Name = "btnShowCode";

            txtWebsite.Name = "txtWebsite";
            txtWebsite.Location = new Point(-1000, -1000);
            txtWebsite.TabStop = false;

            int shift = txtCaptcha.Bottom + 8 - lblError.Top;
            lblError.Top += shift;
            lblError.MaximumSize = new Size(txtPassword.Width, 0);
            btnLogin.Top += shift + 15;
            btnLogin.TabIndex = 4;
            ClientSize = new Size(ClientSize.Width, ClientSize.Height + shift + 15);

            Controls.AddRange(new Control[] { pictureCaptcha, btnShowCode, txtCaptcha, txtWebsite });

            hideTimer.Tick += hideTimer_Tick;
            lockoutTimer.Tick += lockoutTimer_Tick;
        }

        private void btnShowCode_Click(object sender, EventArgs e)
        {
            resetCaptcha();
            pictureCaptcha.Image = captcha.create(pictureCaptcha.ClientSize.Width, pictureCaptcha.ClientSize.Height);
            btnShowCode.Enabled = false;
            hideTimer.Start();
        }

        private void hideTimer_Tick(object sender, EventArgs e)
        {
            resetCaptcha();
            txtCaptcha.Enabled = true;
            txtCaptcha.Focus();
        }

        private void resetCaptcha()
        {
            hideTimer.Stop();
            pictureCaptcha.Image?.Dispose();
            pictureCaptcha.Image = null;
            btnShowCode.Enabled = true;
            txtCaptcha.Clear();
            txtCaptcha.Enabled = false;
        }

        private bool showLockout(string username)
        {
            int seconds = protectionService.getLockoutSeconds(username);
            if (seconds <= 0) return false;

            lockedUsername = username;
            lblError.Text = $"Konto zablokowane. Pozostało: {seconds / 60:00}:{seconds % 60:00}";
            lockoutTimer.Start();
            return true;
        }

        private void lockoutTimer_Tick(object sender, EventArgs e)
        {
            try
            {
                if (!showLockout(lockedUsername))
                {
                    lockoutTimer.Stop();
                    lblError.Text = "Blokada wygasła. Możesz się zalogować.";
                }
            }
            catch (Exception ex)
            {
                lockoutTimer.Stop();
                lblError.Text = ex.Message;
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            hideTimer.Dispose();
            lockoutTimer.Dispose();
            base.OnFormClosed(e);
        }

        private void btnLogin_Click(object sender, EventArgs e)
        {
            string username = txtUsername.Text.Trim();
            string password = txtPassword.Text;

            lockoutTimer.Stop();

            try
            {
                if (txtWebsite.Text.Length > 0)
                {
                    protectionService.logEvent("pulapkaNaBota", username);
                    auditService.log(username, "pulapkaNaBota", "Wypełnione ukryte pole formularza logowania", false);
                    ShowGenericError();
                    return;
                }

                if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
                {
                    lblError.Text = "Wypełnij wszystkie pola!";
                    return;
                }

                if (string.Equals(username, protectionService.honeyUsername, StringComparison.OrdinalIgnoreCase))
                {
                    protectionService.triggerHoneyAlert(username);
                    ShowGenericError();
                    return;
                }

                if (showLockout(username))
                {
                    protectionService.logEvent("blokada", username);
                    auditService.log(username, "logowanieNieudane", "Próba logowania podczas blokady konta", false);
                    resetCaptcha();
                    return;
                }

                bool isCaptchaValid = captcha.verify(txtCaptcha.Text);
                resetCaptcha();

                if (!isCaptchaValid)
                {
                    protectionService.logEvent("captcha", username);
                    auditService.log(username, "logowanieNieudane", "Błędny lub wygasły kod CAPTCHA", false);
                    protectionService.registerFailure(username);
                    if (!showLockout(username))
                    {
                        lblError.Text = "Błędny lub wygasły kod CAPTCHA.";
                    }
                    return;
                }

                using (SqlConnection conn = new SqlConnection(connectionString))
                {
                    conn.Open();

                    string query = @"SELECT u.Id, u.Username, u.PasswordHash, u.Salt, r.RoleName, r.Permissions, 
                                            u.IsBlocked, u.IsFirstLogin, u.TempPasswordExpiry, u.PasswordNeverExpires 
                                     FROM [Users] u 
                                     JOIN [Roles] r ON u.RoleId = r.Id 
                                     WHERE u.[Username] = @username";

                    using (SqlCommand cmd = new SqlCommand(query, conn))
                    {
                        cmd.Parameters.AddWithValue("@username", username);

                        using (SqlDataReader reader = cmd.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                int id = reader.GetInt32(0);
                                string dbUsername = reader.GetString(1);
                                string storedHash = reader.GetString(2);
                                string storedSalt = reader.GetString(3);
                                string role = reader.GetString(4);
                                string permissions = reader.GetString(5);
                                bool isBlocked = reader.GetBoolean(6);
                                bool isFirstLogin = reader.GetBoolean(7);
                                DateTime? tempExpiry = reader.IsDBNull(8) ? (DateTime?)null : reader.GetDateTime(8);
                                bool passwordNeverExpired = !reader.IsDBNull(9) && reader.GetBoolean(9);

                                if (isBlocked)
                                {
                                    auditService.log(username, "odmowaDostepu", "Próba logowania na konto zablokowane przez administratora", false);

                                    MessageBox.Show("Twoje konto zostało zablokowane. Skontaktuj się z administratorem.",
                                                    "Konto zablokowane",
                                                    MessageBoxButtons.OK,
                                                    MessageBoxIcon.Error);

                                    txtPassword.Clear();
                                    txtPassword.Focus();
                                    return;
                                }

                                if (isFirstLogin && tempExpiry.HasValue && DateTime.Now > tempExpiry.Value)
                                {
                                    auditService.log(username, "odmowaDostepu", "Próba logowania wygasłym hasłem jednorazowym", false);

                                    MessageBox.Show("Hasło jednorazowe wygasło. Skontaktuj się z administratorem.",
                                                    "Wygasłe hasło", MessageBoxButtons.OK, MessageBoxIcon.Warning);

                                    txtPassword.Clear();
                                    txtPassword.Focus();
                                    return;
                                }

                                bool isPasswordValid = SecurityService.VerifyPassword(password, storedHash, storedSalt);

                                if (isPasswordValid)
                                {
                                    bool isPasswordExpired = false;

                                    if (!passwordNeverExpired)
                                    {
                                        isPasswordExpired = tempExpiry.HasValue && DateTime.Now >= tempExpiry.Value;
                                    }

                                    protectionService.resetFailures(username);
                                    protectionService.logEvent("logowanie", username);
                                    auditService.currentUser = dbUsername;
                                    auditService.log(dbUsername, "logowanie", "Zalogowano pomyślnie", true);

                                    IsAuthenticated = true;
                                    LoggedInUserId = id;
                                    LoggedInRole = role;
                                    LoggedInPermissions = permissions;

                                    IsFirstLogin = (isFirstLogin || isPasswordExpired);

                                    this.DialogResult = DialogResult.OK;
                                    this.Close();
                                }
                                else
                                {
                                    auditService.log(username, "logowanieNieudane", "Niepoprawne hasło", false);
                                    protectionService.registerFailure(username);
                                    ShowGenericError();
                                    showLockout(username);
                                }
                            }
                            else
                            {
                                auditService.log(username, "logowanieNieudane", "Nieistniejący użytkownik", false);
                                ShowGenericError();
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Błąd połączenia z bazą danych: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ShowGenericError()
        {
            lblError.Text = "Login lub hasło niepoprawne";
            txtPassword.Clear();
            txtUsername.Focus();
        }
    }
}