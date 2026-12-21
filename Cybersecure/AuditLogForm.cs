using Cybersecure.Services;
using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;

namespace Cybersecure
{
    public partial class AuditLogForm : Form
    {
        private const string connectionString = @"Server=(localdb)\mssqllocaldb;Database=Cybersecure;Trusted_Connection=True;";
        private readonly bool isAdmin;
        private readonly TextBox txtUser = new TextBox();
        private readonly DateTimePicker dtpFrom = new DateTimePicker();
        private readonly DateTimePicker dtpTo = new DateTimePicker();
        private readonly ComboBox cmbAction = new ComboBox();
        private readonly DataGridView dgvLog = new DataGridView();
        private readonly Label lblStatus = new Label();
        private readonly string[] actions =
        {
            "logowanie", "logowanieNieudane", "wylogowanie", "blokadaKonta", "zmianaHasla", "resetHasla",
            "utworzenieUzytkownika", "blokowanieUzytkownika", "odblokowanieUzytkownika", "usuniecieUzytkownika",
            "zmianaRoli", "zmianaUstawien", "odmowaDostepu", "kontoPulapka", "pulapkaNaBota",
            "alertLogowania", "alertHasla", "przegladDziennika", "eksportDziennika", "weryfikacjaDziennika"
        };

        public AuditLogForm(bool isAdmin)
        {
            this.isAdmin = isAdmin;
            initControls();
            auditService.log(auditService.currentUser, "przegladDziennika", "Otwarto przeglądarkę dziennika zdarzeń", true);
            loadLog();
        }

        private void initControls()
        {
            Text = "Dziennik zdarzeń";
            ClientSize = new Size(1000, 560);
            StartPosition = FormStartPosition.CenterScreen;

            txtUser.Location = new Point(90, 12);
            txtUser.Width = 120;

            dtpFrom.Location = new Point(255, 12);
            dtpFrom.Width = 110;
            dtpFrom.Format = DateTimePickerFormat.Short;
            dtpFrom.ShowCheckBox = true;
            dtpFrom.Checked = false;

            dtpTo.Location = new Point(400, 12);
            dtpTo.Width = 110;
            dtpTo.Format = DateTimePickerFormat.Short;
            dtpTo.ShowCheckBox = true;
            dtpTo.Checked = false;

            cmbAction.Location = new Point(555, 12);
            cmbAction.Width = 170;
            cmbAction.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbAction.Items.Add("Wszystkie");
            cmbAction.Items.AddRange(actions);
            cmbAction.SelectedIndex = 0;

            var btnFilter = new Button { Text = "Filtruj", Location = new Point(740, 10), Size = new Size(80, 27) };
            btnFilter.Click += (s, e) => loadLog();

            var btnExport = new Button { Text = "Eksportuj do CSV", Location = new Point(12, 45), Size = new Size(130, 27) };
            btnExport.Click += btnExport_Click;

            var btnVerify = new Button { Text = "Weryfikuj integralność", Location = new Point(150, 45), Size = new Size(160, 27), Visible = isAdmin };
            btnVerify.Click += btnVerify_Click;

            lblStatus.AutoSize = true;
            lblStatus.Location = new Point(320, 51);

            var btnClose = new Button
            {
                Text = isAdmin ? "Zamknij" : "Wyloguj",
                Location = new Point(ClientSize.Width - 112, 45),
                Size = new Size(100, 27),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            btnClose.Click += btnClose_Click;

            dgvLog.Location = new Point(12, 80);
            dgvLog.Size = new Size(ClientSize.Width - 24, ClientSize.Height - 92);
            dgvLog.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            dgvLog.ReadOnly = true;
            dgvLog.AllowUserToAddRows = false;
            dgvLog.AllowUserToDeleteRows = false;
            dgvLog.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            dgvLog.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.AllCells;

            Controls.AddRange(new Control[]
            {
                new Label { Text = "Użytkownik:", AutoSize = true, Location = new Point(12, 16) },
                txtUser,
                new Label { Text = "Od:", AutoSize = true, Location = new Point(230, 16) },
                dtpFrom,
                new Label { Text = "Do:", AutoSize = true, Location = new Point(375, 16) },
                dtpTo,
                new Label { Text = "Typ:", AutoSize = true, Location = new Point(520, 16) },
                cmbAction,
                btnFilter,
                btnExport,
                btnVerify,
                lblStatus,
                btnClose,
                dgvLog
            });
        }

        private void loadLog()
        {
            try
            {
                var where = new List<string>();
                using (SqlConnection conn = new SqlConnection(connectionString))
                using (SqlCommand cmd = new SqlCommand())
                {
                    cmd.Connection = conn;

                    if (txtUser.Text.Trim() != string.Empty)
                    {
                        where.Add("Username LIKE @user");
                        cmd.Parameters.AddWithValue("@user", "%" + txtUser.Text.Trim() + "%");
                    }
                    if (dtpFrom.Checked)
                    {
                        where.Add("EventDate >= @from");
                        cmd.Parameters.AddWithValue("@from", dtpFrom.Value.Date);
                    }
                    if (dtpTo.Checked)
                    {
                        where.Add("EventDate < @to");
                        cmd.Parameters.AddWithValue("@to", dtpTo.Value.Date.AddDays(1));
                    }
                    if (cmbAction.SelectedIndex > 0)
                    {
                        where.Add("Action = @action");
                        cmd.Parameters.AddWithValue("@action", cmbAction.Text);
                    }

                    cmd.CommandText = "SELECT Id, EventDate, Username, IpAddress, Action, Description, Result FROM [AuditLog]"
                                      + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : string.Empty)
                                      + " ORDER BY Id DESC";

                    var table = new DataTable();
                    using (var adapter = new SqlDataAdapter(cmd))
                    {
                        adapter.Fill(table);
                    }
                    dgvLog.DataSource = table;
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show("Błąd ładowania dziennika: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnExport_Click(object sender, EventArgs e)
        {
            var table = dgvLog.DataSource as DataTable;
            if (table == null) return;

            using (var dialog = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = "dziennik.csv" })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;

                try
                {
                    var lines = new List<string> { string.Join(";", table.Columns.Cast<DataColumn>().Select(c => c.ColumnName)) };
                    foreach (DataRow row in table.Rows)
                    {
                        lines.Add(string.Join(";", row.ItemArray.Select(v => "\"" + (v is DateTime ? ((DateTime)v).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : Convert.ToString(v, CultureInfo.InvariantCulture)).Replace("\"", "\"\"") + "\"")));
                    }
                    File.WriteAllLines(dialog.FileName, lines, new UTF8Encoding(true));

                    auditService.log(auditService.currentUser, "eksportDziennika", "Wyeksportowano " + table.Rows.Count + " wpisów do pliku " + dialog.FileName, true);
                    MessageBox.Show("Wyeksportowano wpisów: " + table.Rows.Count, "Eksport", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    auditService.log(auditService.currentUser, "eksportDziennika", "Błąd eksportu dziennika: " + ex.Message, false);
                    MessageBox.Show("Błąd eksportu: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                loadLog();
            }
        }

        private void btnVerify_Click(object sender, EventArgs e)
        {
            if (!isAdmin)
            {
                auditService.log(auditService.currentUser, "odmowaDostepu", "Próba weryfikacji dziennika bez uprawnień administratora", false);
                return;
            }

            try
            {
                var problems = auditService.verify();
                bool isOk = problems.Count == 0;
                string text = isOk ? "Dziennik nienaruszony." : "Wykryto ingerencję w dziennik:\r\n" + string.Join("\r\n", problems);

                auditService.log(auditService.currentUser, "weryfikacjaDziennika", isOk ? "Dziennik nienaruszony" : "Wykryto ingerencję: " + string.Join("; ", problems), isOk);

                lblStatus.ForeColor = isOk ? Color.Green : Color.Red;
                lblStatus.Text = isOk ? "Dziennik nienaruszony" : "Wykryto ingerencję w dziennik";
                MessageBox.Show(text, "Weryfikacja dziennika", MessageBoxButtons.OK, isOk ? MessageBoxIcon.Information : MessageBoxIcon.Error);
                loadLog();
            }
            catch (Exception ex)
            {
                auditService.log(auditService.currentUser, "weryfikacjaDziennika", "Błąd weryfikacji dziennika: " + ex.Message, false);
                MessageBox.Show("Błąd weryfikacji: " + ex.Message, "Błąd", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void btnClose_Click(object sender, EventArgs e)
        {
            if (!isAdmin)
            {
                DialogResult = DialogResult.Retry;
            }
            Close();
        }
    }
}