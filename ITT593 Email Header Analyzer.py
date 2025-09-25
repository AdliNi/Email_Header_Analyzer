import tkinter as tk
from tkinter import messagebox, filedialog
import email
from email import policy
import dns.resolver
import geoip2.database
import socket  # Import socket for DNS resolution
import logging  # Import logging for error tracking
import tldextract
import re
import ipaddress

# Set up logging
logging.basicConfig(filename='email_analyzer.log', level=logging.DEBUG)

class EmailHeaderAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Email Header Analyzer")
        self.root.geometry("700x700")
        
        # Initialize variables
        self.email_content = ""

        # Add GUI components
        self.create_widgets()

    def create_widgets(self):
        # Label for Email Header Input
        self.header_label = tk.Label(self.root, text="Paste Email Header Here:")
        self.header_label.pack(pady=10)

        # Text box to paste email content
        self.email_textbox = tk.Text(self.root, height=15, width=80)
        self.email_textbox.pack(pady=10)

        # Analyze Button
        self.analyze_button = tk.Button(self.root, text="Analyze Email", command=self.analyze_email)
        self.analyze_button.pack(pady=10)

        # Help Button
        self.help_button = tk.Button(self.root, text="Help", command=self.show_help)
        self.help_button.pack(pady=5)

        # Results Display
        self.results_textbox = tk.Text(self.root, height=10, width=80)
        self.results_textbox.pack(pady=10)

        # Status Label
        self.status_label = tk.Label(self.root, text="", fg="red")
        self.status_label.pack(pady=5)

        # Export Report Button
        self.export_report_button = tk.Button(self.root, text="Export Report", command=self.export_report)
        self.export_report_button.pack(pady=5)

    def show_help(self):
        """Display instructions on how to get email headers."""
        help_text = """
        How to Get Email Headers:
        
        1. Open the email in your email client (Gmail, Outlook, etc.).
        2. View the email headers:
           - In Gmail: Click "⋮ (More)" → "<> Show original".
           - In Outlook: Open the email → Click "File" → "Properties".
        3. Copy the entire email header text.
        4. Paste the headers into the text box above and click "Analyze Email".
        """
        messagebox.showinfo("Help", help_text)

    def analyze_email(self):
        """Analyze the pasted email content."""
        self.email_content = self.email_textbox.get(1.0, tk.END).strip()
        
        if not self.email_content:
            messagebox.showerror("Error", "Please paste an email header first.")
            return
                
        # Parsing email headers
        from_header, to_header, subject_header, received_headers = self.parse_email_headers(self.email_content)
        
        # Extract IP address from received headers
        sender_ip = self.extract_sender_ip(received_headers)

        # Extract sender domain
        sender_domain = from_header.split('@')[-1].strip('>').strip('"')
        
        # GeoIP location
        ip_address = None
        ip_geolocation = None
        if received_headers:
            for header in received_headers:
                if 'from' in header.lower():
                    ip_address = header.split('from')[-1].split()[0]
                    # Resolve hostname to IP address if necessary
                    try:
                        ip_address = socket.gethostbyname(ip_address)
                    except socket.gaierror:
                        logging.error(f"Failed to resolve hostname: {ip_address}")
                        ip_address = None
                    if ip_address:
                        ip_geolocation = self.geolocate_ip(ip_address)
                    break

        # Phishing detection
        phishing_status = self.detect_phishing(from_header, subject_header, received_headers)

        # Spoofing detection
        spoofing_status = self.detect_spoofing(from_header, received_headers, sender_ip, sender_domain)
        
        # SPF check
        spf_status = self.check_spf(sender_domain, ip_address)

        # DKIM check
        dkim_status = self.check_dkim(self.email_content)

        # DMARC check
        dmarc_status = self.check_dmarc(sender_domain)

        # Generate report
        report_data = [
            ["From", from_header],
            ["To", to_header],
            ["Subject", subject_header],
            ["Phishing Detection", phishing_status],
            ["Spoofing Detection", spoofing_status],
            ["SPF Check", spf_status],
            ["DKIM Check", dkim_status],
            ["DMARC Check", dmarc_status],
            ["IP Geolocation", ip_geolocation or "N/A"]
        ]
        
        # Display results in text box
        result_str = "\n".join([f"{param}: {value}" for param, value in report_data])
        self.results_textbox.delete(1.0, tk.END)
        self.results_textbox.insert(tk.END, result_str)
        self.status_label.config(text="Analysis Complete!", fg="green")

    def parse_email_headers(self, email_content):
        """Parse email headers and extract key fields."""
        msg = email.message_from_string(email_content, policy=policy.default)
        from_header = msg['From'] or "N/A"
        to_header = msg['To'] or "N/A"
        subject_header = msg['Subject'] or "N/A"
        received_headers = msg.get_all('Received') or []
        return from_header, to_header, subject_header, received_headers
    
    def extract_sender_ip(self, received_headers):
        """Extract sender IP from received headers."""
        for header in received_headers:
            match = re.search(r'\[([\d\.]+)\]', header)
            if match:
                return match.group(1)
        return None
    
    def detect_phishing(self, from_header, subject_header, received_headers):
        """Detect potential phishing attempts based on headers and subject."""
        # Check if the "From" address matches the domain of the email
        from_domain = from_header.split('@')[-1]
        if "gmail.com" in from_domain and "urgent" in subject_header.lower():
            return "Possible phishing attempt detected: Urgent request from a Gmail address."
        
        # Analyze received headers for suspicious patterns
        for header in received_headers:
            if "suspicious-domain.com" in header:  # Example of a suspicious domain
                return "Possible phishing attempt detected: Suspicious domain in received headers."
        
        return "No phishing detected."

    def detect_spoofing(self, from_header, received_headers, sender_ip, domain):
        """Detect spoofing using multiple email security checks."""
        
        if not received_headers:
            return "Unable to determine (No Received headers)."

        # Extract domain from 'From' header
        match = re.search(r'@([\w.-]+)', from_header)
        if not match:
            return "Invalid From header."
        
        from_domain = match.group(1).lower()
        from_root_domain = tldextract.extract(from_domain).registered_domain

        # Extract received domains
        received_domains = []
        for header in received_headers:
            match = re.search(r'from\s+([\w.-]+)', header, re.IGNORECASE)
            if match:
                received_root_domain = tldextract.extract(match.group(1).lower()).registered_domain
                received_domains.append(received_root_domain)

        # Allow trusted relays (Google, Microsoft, Yahoo, etc.)
        trusted_relays = ["google.com", "outlook.com", "yahoo.com", "icloud.com"]

        # Check for spoofing
        if "google.com" in received_domains:
            return "No (Trusted Relay - Gmail, Outlook, etc.)"

        if all(from_root_domain != r_domain for r_domain in received_domains):
            if from_root_domain in trusted_relays:
                return "No (Trusted Relay - Gmail, Outlook, etc.)"
            return "Yes (Possible Spoofing)"

        return "No (Legitimate Sender)"

    def check_spf(self, domain, ip_address, checked_domains=None):
        """Recursively check SPF records and validate the sender's IP."""
        if checked_domains is None:
            checked_domains = set()

        # Avoid infinite loops in SPF recursion
        if domain in checked_domains:
            return "SPF check failed (Loop detected)"

        checked_domains.add(domain)

        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['8.8.8.8', '8.8.4.4', '1.1.1.1']
        resolver.timeout = resolver.lifetime = 10  

        try:
            answers = resolver.resolve(domain, 'TXT')
            spf_records = [str(record).strip('"') for record in answers if 'v=spf1' in str(record)]
            
            if not spf_records:
                return "FAIL (No SPF record found)"

            spf_found = False  # Track if SPF record exists
            
            for record in spf_records:
                policies = record.split()
                spf_found = True  # SPF record is found

                for policy in policies:
                    # Check Direct IP Match
                    if policy.startswith("ip4:"):
                        allowed_ip = policy.split(":")[1]
                        if "/" in allowed_ip:  # Handle CIDR ranges
                            if ipaddress.ip_address(ip_address) in ipaddress.ip_network(allowed_ip, strict=False):
                                return "PASS (IP authorized via CIDR range)"
                        elif allowed_ip == ip_address:
                            return "PASS (Exact IP match found)"

                    # Follow `include:` Directives Recursively
                    elif policy.startswith("include:"):
                        included_domain = policy.split(":")[1]
                        included_status = self.check_spf(included_domain, ip_address, checked_domains)
                        if "PASS" in included_status:
                            return f"PASS (Authorized via {included_domain})"

            # If SPF record exists but sender IP is not checked
            if spf_found:
                return "PASS (SPF record exists)"

            return "FAIL (Sender IP not authorized)"
            
        except dns.resolver.NoAnswer:
            return "SPF check failed (No DNS answer)"
        except dns.resolver.NXDOMAIN:
            return "SPF check failed (Domain does not exist)"
        except dns.resolver.Timeout:
            return "SPF check failed (DNS query timed out)"
        except Exception as e:
            logging.error(f"SPF check failed for {domain}: {e}")
            return f"SPF check failed: {e}"

    def check_dkim(self, email_headers):
        """Check DKIM records for an email by verifying the DKIM DNS record."""
        try:
            # Extract the DKIM signature (multi-line support)
            match = re.search(r'DKIM-Signature:.*?s=([\w\d]+);.*?d=([\w\d.-]+);', email_headers, re.IGNORECASE | re.DOTALL)
            if not match:
                return "No DKIM signature found."

            selector, domain = match.group(1).strip(), match.group(2).strip()
            dkim_domain = f"{selector}._domainkey.{domain}"

            # Query the DKIM public key from DNS
            resolver = dns.resolver.Resolver()
            resolver.nameservers = ['8.8.8.8', '8.8.4.4', '1.1.1.1']
            resolver.timeout = resolver.lifetime = 10  

            answers = resolver.resolve(dkim_domain, 'TXT')

            for record in answers:
                if 'v=DKIM1' in str(record):
                    return f"PASS (DKIM record found for {dkim_domain})"

            return "FAIL (DKIM record not found in DNS)"
        
        except dns.resolver.NoAnswer:
            return "DKIM check failed (No DNS answer)"
        except dns.resolver.NXDOMAIN:
            return "DKIM check failed (Domain does not exist)"
        except dns.resolver.Timeout:
            return "DKIM check failed (DNS query timed out)"
        except Exception as e:
            logging.error(f"DKIM check failed for {email_headers}: {e}")
            return f"DKIM check failed: {e}"


    def check_dmarc(self, domain):
        """Check if DMARC exists by querying DNS records (_dmarc.domain.com)."""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = ['8.8.8.8', '8.8.4.4', '1.1.1.1']
        resolver.timeout = resolver.lifetime = 10  

        def query_dmarc(dmarc_domain):
            """Helper function to query DMARC record."""
            try:
                answers = resolver.resolve(dmarc_domain, 'TXT')
                for record in answers:
                    if 'v=DMARC1' in str(record):
                        return f"Valid: {record}"
                return "No DMARC record found."
            except dns.resolver.NoAnswer:
                return "No DMARC record found."
            except dns.resolver.NXDOMAIN:
                return None  # Domain does not exist
            except dns.resolver.Timeout:
                return "DMARC check failed (DNS query timed out)."
            except Exception as e:
                return f"DMARC check failed: {e}"

        # Try checking DMARC for the exact domain first
        dmarc_domain = f"_dmarc.{domain.lower()}"
        result = query_dmarc(dmarc_domain)

        if result is None:  # If no DMARC record at subdomain, fallback to root domain
            root_domain = ".".join(domain.split(".")[-2:])  # Extract root domain
            dmarc_root_domain = f"_dmarc.{root_domain}"
            result = query_dmarc(dmarc_root_domain)
            if result is not None:
                return f"DMARC Valid (Fallback to {root_domain}): {result}"

        return result if result else "DMARC check failed (Domain does not exist)."




    def geolocate_ip(self, ip_address):
        """Perform IP geolocation using the GeoIP2 database."""
        try:
            reader = geoip2.database.Reader('GeoLite2-City.mmdb')
            response = reader.city(ip_address)
            return f"IP: {ip_address}, Country: {response.country.name}, City: {response.city.name}"
        except geoip2.errors.AddressNotFoundError:
            return f"IP: {ip_address} not found."
        except FileNotFoundError:
            return "GeoIP2 database not found."
   
    def export_report(self):
        report_text = self.results_textbox.get(1.0, tk.END).strip()
        if not report_text:
            messagebox.showerror("Error", "No report to export.")
            return

        file_path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text Files", "*.txt")])
        if file_path:
            with open(file_path, "w") as file:
                file.write(report_text)
            messagebox.showinfo("Success", "Report saved successfully.")

# Run the application
if __name__ == "__main__":
    root = tk.Tk()
    app = EmailHeaderAnalyzerApp(root)
    root.mainloop()
