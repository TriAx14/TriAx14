import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox          
import threading
import datetime
import os
import hashlib

class FileIntegrityChecker:
    """Classe pour vérifier l'intégrité des fichiers en utilisant des algorithmes de hash"""
    def __init__(self, algorithm='sha256', log_file='file_integrity.log'):
        self.algorithm = algorithm.lower()
        self.log_file = log_file
        self.supported_algorithms = ['md5', 'sha1', 'sha256', 'sha512']
        if self.algorithm not in self.supported_algorithms:
            raise ValueError(f"Algorithme non supporté. Utilisez: {', '.join(self.supported_algorithms)}")
        self._init_log_file()

    def _init_log_file(self):
        if not os.path.exists(self.log_file):
            with open(self.log_file, 'w', encoding='utf-8') as f:
                f.write("# Log d'intégrité des fichiers\n")
                f.write("# Format: [TIMESTAMP] ACTION | FICHIER | HASH | DETAILS\n")
                f.write("# " + "="*70 + "\n\n")

    def _log_action(self, action, file_path, file_hash=None, details=None):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                log_entry = f"[{timestamp}] {action} | {file_path}"
                if file_hash:
                    log_entry += f" | {file_hash[:16]}..."
                if details:
                    log_entry += f" | {details}"
                log_entry += "\n"
                f.write(log_entry)
        except Exception as e:
            print(f"Erreur lors de l'écriture du log: {str(e)}")

    def calculate_file_hash(self, file_path):
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Le fichier '{file_path}' n'existe pas")
        hash_obj = getattr(hashlib, self.algorithm)()
        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_obj.update(chunk)
            return hash_obj.hexdigest()
        except PermissionError:
            raise PermissionError(f"Pas de permission pour lire le fichier '{file_path}'")
        except Exception as e:
            raise Exception(f"Erreur lors du calcul du hash: {str(e)}")

    def verify_file_integrity(self, file_path, reference_hash):
        try:
            reference_hash = reference_hash.strip().lower()
            expected_lengths = {'md5': 32, 'sha1': 40, 'sha256': 64, 'sha512': 128}
            expected_length = expected_lengths[self.algorithm]
            if len(reference_hash) != expected_length:
                raise ValueError(f"Hash de référence invalide pour {self.algorithm.upper()}. "
                                 f"Longueur attendue: {expected_length}, reçue: {len(reference_hash)}")
            if not all(c in '0123456789abcdef' for c in reference_hash):
                raise ValueError("Le hash de référence contient des caractères non-hexadécimaux")
            current_hash = self.calculate_file_hash(file_path)
            file_stat = os.stat(file_path)
            modification_time = datetime.datetime.fromtimestamp(file_stat.st_mtime)
            file_size = file_stat.st_size
            integrity_ok = (current_hash.lower() == reference_hash.lower())
            status = "INTÉGRITÉ_OK" if integrity_ok else "INTÉGRITÉ_COMPROMISE"
            details = f"Hash référence: {reference_hash} - {status}"
            self._log_action("VÉRIFICATION_HASH", file_path, current_hash, details)
            result = {
                'integrité_ok': integrity_ok,
                'fichier': file_path,
                'hash_actuel': current_hash,
                'hash_reference': reference_hash,
                'taille': file_size,
                'date_modification': modification_time,
                'algorithme': self.algorithm.upper(),
                'date_verification': datetime.datetime.now()
            }
            return result
        except Exception as e:
            error_msg = str(e)
            self._log_action("ERREUR_VÉRIFICATION", file_path, None, error_msg)
            return {
                'erreur': error_msg,
                'integrité_ok': False,
                'fichier': file_path
            }

    def _check_file_modifications(self, file_path):
        current_hash = self.calculate_file_hash(file_path)
        file_stat = os.stat(file_path)
        modification_time = datetime.datetime.fromtimestamp(file_stat.st_mtime)
        file_size = file_stat.st_size
        last_hash = None
        last_check_time = None
        try:
            if os.path.exists(self.log_file):
                with open(self.log_file, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                for line in reversed(lines):
                    if file_path in line and not line.startswith('#'):
                        parts = line.split(' | ')
                        if len(parts) >= 3:
                            timestamp_part = parts[0].strip('[]')
                            try:
                                last_check_time = datetime.datetime.strptime(timestamp_part, "%Y-%m-%d %H:%M:%S")
                            except:
                                continue
                            hash_part = parts[2].replace('...', '')
                            if current_hash.startswith(hash_part):
                                last_hash = current_hash
                            else:
                                last_hash = hash_part
                            break
        except Exception as e:
            print(f"Erreur lors de la lecture du log: {str(e)}")
        is_modified = last_hash is not None and last_hash != current_hash
        is_new_file = last_hash is None
        return {
            'fichier': file_path,
            'hash_actuel': current_hash,
            'hash_precedent': last_hash,
            'modifie': is_modified,
            'nouveau_fichier': is_new_file,
            'taille': file_size,
            'date_modification': modification_time,
            'derniere_verification': last_check_time
        }

    def compare_files(self, file1_path, file2_path):
        try:
            mod_info1 = self._check_file_modifications(file1_path)
            mod_info2 = self._check_file_modifications(file2_path)
            hash1 = mod_info1['hash_actuel']
            hash2 = mod_info2['hash_actuel']
            file1_size = mod_info1['taille']
            file2_size = mod_info2['taille']
            identical = (hash1 == hash2)
            comparison_details = f"Comparé avec {file2_path} - {'IDENTIQUE' if identical else 'DIFFÉRENT'}"
            self._log_action("COMPARAISON", file1_path, hash1, comparison_details)
            self._log_action("COMPARAISON", file2_path, hash2, f"Comparé avec {file1_path} - {'IDENTIQUE' if identical else 'DIFFÉRENT'}")
            result = {
                'identique': identical,
                'fichier1': {
                    'chemin': file1_path,
                    'hash': hash1,
                    'taille': file1_size,
                    'modifie': mod_info1['modifie'],
                    'nouveau': mod_info1['nouveau_fichier'],
                    'date_modification': mod_info1['date_modification']
                },
                'fichier2': {
                    'chemin': file2_path,
                    'hash': hash2,
                    'taille': file2_size,
                    'modifie': mod_info2['modifie'],
                    'nouveau': mod_info2['nouveau_fichier'],
                    'date_modification': mod_info2['date_modification']
                },
                'algorithme': self.algorithm.upper()
            }
            return result
        except Exception as e:
            error_msg = str(e)
            self._log_action("ERREUR", f"{file1_path}, {file2_path}", None, error_msg)
            return {
                'erreur': error_msg,
                'identique': False
            }

    def get_log_entries(self, limit=50):
        if not os.path.exists(self.log_file):
            return []
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            entries = []
            for line in reversed(lines):
                if line.startswith('#') or line.strip() == '':
                    continue
                entries.append(line.strip())
                if len(entries) >= limit:
                    break
            return entries
        except Exception as e:
            print(f"Erreur lors de la lecture du log: {str(e)}")
            return []

class FileIntegrityGUI:
    """Interface graphique pour le contrôle d'intégrité des fichiers avec CustomTkinter"""
    def __init__(self, root):
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.root = root
        self.root.title("🔐 Contrôleur d'Intégrité des Fichiers")
        self.root.geometry("950x800")
        self.file1_path = tk.StringVar()
        self.file2_path = tk.StringVar()
        self.single_file_path = tk.StringVar()
        self.reference_hash = tk.StringVar()
        self.algorithm = tk.StringVar(value='sha256')
        self.checker = None
        self.setup_ui()
        self.create_checker()

    def setup_ui(self):
        main_frame = ctk.CTkFrame(self.root, corner_radius=10)
        main_frame.pack(fill="both", expand=True, padx=10, pady=10)
        title_label = ctk.CTkLabel(main_frame, text="🔐 Contrôleur d'Intégrité des Fichiers",
                                   font=ctk.CTkFont(size=20, weight="bold"))
        title_label.pack(pady=(0, 20))
        self.tabview = ctk.CTkTabview(main_frame, width=900, height=300)
        self.tabview.pack(fill="x", pady=(0, 10))
        # Onglet 1: Comparaison de fichiers
        self.tabview.add("Comparer 2 fichiers")
        compare_tab = self.tabview.tab("Comparer 2 fichiers")
        files_frame = ctk.CTkFrame(compare_tab, corner_radius=10)
        files_frame.pack(fill="x", pady=10, padx=10)
        ctk.CTkLabel(files_frame, text="Fichier 1:").grid(row=0, column=0, padx=(10, 5), pady=5, sticky="w")
        self.file1_entry = ctk.CTkEntry(files_frame, textvariable=self.file1_path, width=400)
        self.file1_entry.grid(row=0, column=1, padx=5, pady=5, sticky="w")
        ctk.CTkButton(files_frame, text="Parcourir", command=self.browse_file1).grid(row=0, column=2, padx=5, pady=5)
        ctk.CTkLabel(files_frame, text="Fichier 2:").grid(row=1, column=0, padx=(10, 5), pady=5, sticky="w")
        self.file2_entry = ctk.CTkEntry(files_frame, textvariable=self.file2_path, width=400)
        self.file2_entry.grid(row=1, column=1, padx=5, pady=5, sticky="w")
        ctk.CTkButton(files_frame, text="Parcourir", command=self.browse_file2).grid(row=1, column=2, padx=5, pady=5)
        self.compare_btn = ctk.CTkButton(compare_tab, text="🔍 Comparer les fichiers",
                                         command=self.compare_files_thread)
        self.compare_btn.pack(pady=10)
        # Onglet 2: Vérification par hash
        self.tabview.add("Vérifier par hash")
        verify_tab = self.tabview.tab("Vérifier par hash")
        verify_frame = ctk.CTkFrame(verify_tab, corner_radius=10)
        verify_frame.pack(fill="x", pady=10, padx=10)
        ctk.CTkLabel(verify_frame, text="Fichier:").grid(row=0, column=0, padx=(10, 5), pady=5, sticky="w")
        self.single_file_entry = ctk.CTkEntry(verify_frame, textvariable=self.single_file_path, width=400)
        self.single_file_entry.grid(row=0, column=1, padx=5, pady=5, sticky="w")
        ctk.CTkButton(verify_frame, text="Parcourir", command=self.browse_single_file).grid(row=0, column=2, padx=5, pady=5)
        ctk.CTkLabel(verify_frame, text="Hash de référence:").grid(row=1, column=0, padx=(10, 5), pady=5, sticky="w")
        self.hash_entry = ctk.CTkEntry(verify_frame, textvariable=self.reference_hash, width=400,
                                       placeholder_text="Coller le hash de référence ici...")
        self.hash_entry.grid(row=1, column=1, padx=5, pady=5, sticky="w")
        verify_buttons_frame = ctk.CTkFrame(verify_tab, corner_radius=10)
        verify_buttons_frame.pack(fill="x", pady=10, padx=10)
        self.verify_btn = ctk.CTkButton(verify_buttons_frame, text="🛡️ Vérifier l'intégrité",
                                        command=self.verify_integrity_thread)
        self.verify_btn.pack(side="left", padx=10)
        self.calculate_hash_btn = ctk.CTkButton(verify_buttons_frame, text="⚙️ Calculer le hash",
                                                command=self.calculate_hash_thread)
        self.calculate_hash_btn.pack(side="left", padx=10)
        # Section algorithme
        algo_frame = ctk.CTkFrame(main_frame, corner_radius=10)
        algo_frame.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(algo_frame, text="Algorithme de hash:").grid(row=0, column=0, padx=(10, 5), pady=5, sticky="w")
        algo_combo = ctk.CTkComboBox(algo_frame, values=['md5', 'sha1', 'sha256', 'sha512'],
                                     variable=self.algorithm, command=self.on_algorithm_change)
        algo_combo.grid(row=0, column=1, padx=5, pady=5, sticky="w")
        # Boutons d'action généraux
        buttons_frame = ctk.CTkFrame(main_frame, corner_radius=10)
        buttons_frame.pack(fill="x", pady=(0, 10))
        ctk.CTkButton(buttons_frame, text="📋 Voir l'historique", command=self.show_history).pack(side="left", padx=10)
        ctk.CTkButton(buttons_frame, text="🗑️ Effacer les résultats", command=self.clear_results).pack(side="left", padx=10)
        # Zone de résultats avec couleurs
        results_frame = ctk.CTkFrame(main_frame, corner_radius=10)
        results_frame.pack(fill="both", expand=True, pady=(0, 10))
        self.results_text = tk.Text(results_frame, wrap=tk.WORD, height=15, font=('Consolas', 12),
                                    bg='#212121', fg='white', insertbackground='white',
                                    selectbackground='#404040')
        self.results_text.tag_configure("success", foreground="#4CAF50")
        self.results_text.tag_configure("error", foreground="#F44336")
        self.results_text.tag_configure("warning", foreground="#FF9800")
        self.results_text.tag_configure("info", foreground="#2196F3")
        self.results_text.tag_configure("hash", foreground="#F44336")
        scrollbar = tk.Scrollbar(results_frame, command=self.results_text.yview)
        self.results_text.config(yscrollcommand=scrollbar.set)
        self.results_text.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=10)
        scrollbar.pack(side="right", fill="y", padx=(0, 10), pady=10)
        self.status_label = ctk.CTkLabel(main_frame, text="Prêt", anchor="w")
        self.status_label.pack(fill="x", pady=(0, 10))

    def create_checker(self):
        try:
            self.checker = FileIntegrityChecker(self.algorithm.get())
        except Exception as e:
            messagebox.showerror("Erreur", f"Erreur lors de l'initialisation: {str(e)}")

    def on_algorithm_change(self, event=None):
        self.create_checker()
        self.update_status(f"Algorithme changé pour {self.algorithm.get().upper()}")
        expected_lengths = {'md5': 32, 'sha1': 40, 'sha256': 64, 'sha512': 128}
        expected_length = expected_lengths[self.algorithm.get()]
        self.hash_entry.configure(placeholder_text=f"Hash {self.algorithm.get().upper()} ({expected_length} caractères)")

    def browse_file1(self):
        filename = filedialog.askopenfilename(
            title="Sélectionner le premier fichier",
            filetypes=[("Tous les fichiers", "*.*")]
        )
        if filename:
            self.file1_path.set(filename)

    def browse_file2(self):
        filename = filedialog.askopenfilename(
            title="Sélectionner le second fichier",
            filetypes=[("Tous les fichiers", "*.*")]
        )
        if filename:
            self.file2_path.set(filename)

    def browse_single_file(self):
        filename = filedialog.askopenfilename(
            title="Sélectionner le fichier à vérifier",
            filetypes=[("Tous les fichiers", "*.*")]
        )
        if filename:
            self.single_file_path.set(filename)

    def update_status(self, message):
        self.status_label.configure(text=message)
        self.root.update_idletasks()

    def insert_colored_text(self, text, tag=None):
        if tag:
            self.results_text.insert(tk.END, text, tag)
        else:
            self.results_text.insert(tk.END, text)

    def compare_files_thread(self):
        if not self.file1_path.get() or not self.file2_path.get():
            messagebox.showwarning("Attention", "Veuillez sélectionner deux fichiers à comparer")
            return
        thread = threading.Thread(target=self.compare_files)
        thread.daemon = True
        thread.start()

    def compare_files(self):
        self.update_status("  Comparaison en cours...")
        try:
            result = self.checker.compare_files(self.file1_path.get(), self.file2_path.get())
            self.display_comparison_result(result)
        except Exception as e:
            messagebox.showerror("Erreur", f"Erreur lors de la comparaison: {str(e)}")
        self.update_status("  Comparaison terminée")

    def display_comparison_result(self, result):
        self.results_text.delete(1.0, tk.END)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.insert_colored_text(f"📅 Comparaison effectuée le: {timestamp}\n", "info")
        self.insert_colored_text("=" * 80 + "\n\n")
        if 'erreur' in result:
            self.insert_colored_text(f"❌ ERREUR: {result['erreur']}\n", "error")
            return
        if result['identique']:
            self.insert_colored_text("✅ FICHIERS IDENTIQUES - Intégrité vérifiée!\n", "success")
        else:
            self.insert_colored_text("❌ FICHIERS DIFFÉRENTS - Intégrité compromise!\n", "error")
        self.insert_colored_text(f"\n🔧 Algorithme utilisé: {result['algorithme']}\n\n", "info")
        self.insert_colored_text("📁 DÉTAILS DES FICHIERS:\n\n")
        # Fichier 1
        f1 = result['fichier1']
        self.insert_colored_text(f"Fichier 1: {f1['chemin']}\n")
        self.insert_colored_text(f"  Hash: {f1['hash']}\n", "hash")
        self.insert_colored_text(f"  Taille: {f1['taille']} octets\n")
        self.insert_colored_text(f"  Date modification: {f1['date_modification']}\n")
        if f1['modifie']:
            self.insert_colored_text("  ⚠️ Fichier modifié depuis la dernière vérification\n", "warning")
        elif f1['nouveau']:
            self.insert_colored_text("  🆕 Nouveau fichier (première vérification)\n", "info")
        else:
            self.insert_colored_text("  ✅ Fichier inchangé\n", "success")
        self.insert_colored_text("\n")
        # Fichier 2
        f2 = result['fichier2']
        self.insert_colored_text(f"Fichier 2: {f2['chemin']}\n")
        self.insert_colored_text(f"  Hash: {f2['hash']}\n", "hash")
        self.insert_colored_text(f"  Taille: {f2['taille']} octets\n")
        self.insert_colored_text(f"  Date modification: {f2['date_modification']}\n")
        if f2['modifie']:
            self.insert_colored_text("  ⚠️ Fichier modifié depuis la dernière vérification\n", "warning")
        elif f2['nouveau']:
            self.insert_colored_text("  🆕 Nouveau fichier (première vérification)\n", "info")
        else:
            self.insert_colored_text("  ✅ Fichier inchangé\n", "success")
        self.insert_colored_text("\n" + "=" * 80 + "\n")
        if result['identique']:
            self.insert_colored_text("🎉 RÉSULTAT: Les fichiers sont identiques - Intégrité confirmée!\n", "success")
        else:
            self.insert_colored_text("⚠️ RÉSULTAT: Les fichiers sont différents - Vérifiez l'intégrité!\n", "error")

    def verify_integrity_thread(self):
        if not self.single_file_path.get():
            messagebox.showwarning("Attention", "Veuillez sélectionner un fichier à vérifier")
            return
        if not self.reference_hash.get().strip():
            messagebox.showwarning("Attention", "Veuillez entrer un hash de référence")
            return
        thread = threading.Thread(target=self.verify_integrity)
        thread.daemon = True
        thread.start()

    def verify_integrity(self):
        self.update_status("Vérification de l'intégrité en cours...")
        try:
            result = self.checker.verify_file_integrity(self.single_file_path.get(), self.reference_hash.get())
            self.display_integrity_result(result)
        except Exception as e:
            messagebox.showerror("Erreur", f"Erreur lors de la vérification: {str(e)}")
        self.update_status("  Vérification terminée")

    def calculate_hash_thread(self):
        if not self.single_file_path.get():
            messagebox.showwarning("Attention", "Veuillez sélectionner un fichier")
            return
        thread = threading.Thread(target=self.calculate_hash)
        thread.daemon = True
        thread.start()

    def calculate_hash(self):
        self.update_status("Calcul du hash en cours...")
        try:
            file_hash = self.checker.calculate_file_hash(self.single_file_path.get())
            self.display_hash_result(file_hash)
        except Exception as e:
            messagebox.showerror("Erreur", f"Erreur lors du calcul: {str(e)}")
        self.update_status("Calcul terminé")

    def display_hash_result(self, file_hash):
        self.results_text.delete(1.0, tk.END)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.insert_colored_text(f"📅 Hash calculé le: {timestamp}\n", "info")
        self.insert_colored_text("=" * 80 + "\n\n")
        self.insert_colored_text(f"📁 Fichier: {self.single_file_path.get()}\n")
        self.insert_colored_text(f"🔧 Algorithme: {self.algorithm.get().upper()}\n")
        self.insert_colored_text(f"🔑 Hash: {file_hash}\n", "hash")
        try:
            file_stat = os.stat(self.single_file_path.get())
            modification_time = datetime.datetime.fromtimestamp(file_stat.st_mtime)
            file_size = file_stat.st_size
            self.insert_colored_text(f"📊 Taille: {file_size} octets\n")
            self.insert_colored_text(f"📅 Dernière modification: {modification_time}\n")
        except:
            pass
        self.insert_colored_text("\n💡 Vous pouvez copier ce hash pour vérifier l'intégrité plus tard.\n", "info")

    def display_integrity_result(self, result):
        self.results_text.delete(1.0, tk.END)
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.insert_colored_text(f"📅 Vérification effectuée le: {timestamp}\n", "info")
        self.insert_colored_text("=" * 80 + "\n\n")
        if 'erreur' in result:
            self.insert_colored_text(f"❌ ERREUR: {result['erreur']}\n", "error")
            return
        if result['integrité_ok']:
            self.insert_colored_text("✅ INTÉGRITÉ CONFIRMÉE - Le fichier n'a pas été modifié!\n", "success")
            hash_tag = "success"
        else:
            self.insert_colored_text("❌ INTÉGRITÉ COMPROMISE - Le fichier a été modifié!\n", "error")
            hash_tag = "error"
        self.insert_colored_text(f"\n🔧 Algorithme utilisé: {result['algorithme']}\n\n", "info")
        self.insert_colored_text("📁 DÉTAILS DU FICHIER:\n\n")
        self.insert_colored_text(f"Fichier: {result['fichier']}\n")
        self.insert_colored_text(f"Hash actuel: {result.get('hash_actuel', '')}\n", hash_tag)
        self.insert_colored_text(f"Hash de référence: {result.get('hash_reference', '')}\n", hash_tag)
        self.insert_colored_text(f"Taille: {result.get('taille', '')} octets\n")
        self.insert_colored_text(f"Dernière modification: {result.get('date_modification', '')}\n")
        self.insert_colored_text(f"Date de vérification: {result.get('date_verification', '')}\n")

    def show_history(self):
        history_window = ctk.CTkToplevel(self.root)
        history_window.title("📋 Historique des vérifications")
        history_window.geometry("800x500")
        history_text = tk.Text(history_window, wrap=tk.WORD, font=('Consolas', 12),
                               bg='#212121', fg='white', insertbackground='white')
        history_text.tag_configure("success", foreground="#4CAF50")
        history_text.tag_configure("error", foreground="#F44336")
        history_text.tag_configure("warning", foreground="#FF9800")
        history_text.tag_configure("info", foreground="#2196F3")
        hist_scrollbar = tk.Scrollbar(history_window, command=history_text.yview)
        history_text.config(yscrollcommand=hist_scrollbar.set)
        history_text.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        hist_scrollbar.pack(side="right", fill="y", padx=(0, 10), pady=10)
        entries = self.checker.get_log_entries(100)
        history_text.insert(tk.END, "📋 HISTORIQUE DES VÉRIFICATIONS D'INTÉGRITÉ\n", "info")
        history_text.insert(tk.END, "=" * 80 + "\n\n")
        if not entries:
            history_text.insert(tk.END, "Aucune entrée trouvée dans l'historique\n", "warning")
        else:
            for entry in entries:
                if "IDENTIQUE" in entry:
                    history_text.insert(tk.END, f"✅ {entry}\n", "success")
                elif "DIFFÉRENT" in entry or "ERREUR" in entry:
                    history_text.insert(tk.END, f"❌ {entry}\n", "error")
                elif "COMPARAISON" in entry:
                    history_text.insert(tk.END, f"🔍 {entry}\n", "info")
                else:
                    history_text.insert(tk.END, f"{entry}\n")
        history_text.config(state=tk.DISABLED)

    def clear_results(self):
        self.results_text.delete(1.0, tk.END)
        self.update_status("Résultats effacés")

def main():
    root = ctk.CTk()
    app = FileIntegrityGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()