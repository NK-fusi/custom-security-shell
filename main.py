from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.history import FileHistory
from scapy.all import *
from collections import Counter
from colorama import Fore, Style, init
import subprocess
import os

init()

def clear():
	os.system("cls" if os.name == "nt" else "clear")
	
def banner():
	print(Fore.CYAN + r"""
 ___ _  _ ___ _    _    
/ __| || | __| |  | |   
\__ \ __ | _|| |__| |__ 
|___/_||_|___|____|____|
""" + Style.RESET_ALL
	)
	
# help Function
def help():
	print(Fore.GREEN + "Here I shall write the description of this tool I am building.\n")
	print(Fore.GREEN + """
   Available Commands:
	
help                     Shows this menu
clear                    Clears the screen
load <file.pcap>         Loads the .pcap file into the system. You can also give the file path 
exit                     Exits the program    
info                     Shows information about the loaded file
cd <directory_path>      Change to the specified directory
analyse                  Analyses the loaded file 
""" + Style.RESET_ALL)

# Load File Command Function
def load_file_command(args, session_data):
	if len(args) < 2:
		print("Usage: load <file>")
		return
		
	file_path = args[1]
	
	if not os.path.exists(file_path):
		print("File not found")
		return
		
	session_data["pcap"] = file_path
	print(Fore.GREEN + "\nSuccessful" + Style.RESET_ALL)
	print(f"Loaded file: {file_path}\n")

# Function to handle system commands	
def execute_system_command(command):
	try:
		result = subprocess.run(command, shell=True)
	except Exception as e:
		print(f"Error: {e}")
		
# Shows session information
def session_info(session_data):
	print("Session Information...")
	print(f"Loaded file: {session_data["pcap"]}")
		
# Function to analyse the loaded file
def analyse_pcap(session_data):
	if not session_data["pcap"]:
		print("File not loaded")
		return
		
	file_path = session_data["pcap"]
	print("\nLoading pcap file...\n")
	
	try:
		packets = rdpcap(file_path)
	except Exception as e:
		print(f"Error reading pcap: {e}")
		return
		
	print(Fore.GREEN + f"[+] Total Packets {len(packets)}\n" + Style.RESET_ALL)
	
	src_ips = Counter()
	dst_ips = Counter()
	protocol = Counter()
	port_scan_tracker = {}
	
	for pkt in packets:
		if pkt.haslayer(IP):
			src = pkt[IP].src
			dst = pkt[IP].dst
			
			src_ips[src] += 1
			dst_ips[dst] += 1
			
			# Protocol Detection
			if TCP in pkt:
				protocol["TCP"] += 1
				
				dport = pkt[TCP].dport
				
				# Track possible port scanning
				if src not in port_scan_tracker:
					port_scan_tracker[src] = set()
					
				port_scan_tracker[src].add(dport)
				
			elif UDP in pkt:
				protocol["UDP"] += 1
				
			else:
				protocol["OTHERS"] += 1
				
	# Display Results
	print(Fore.GREEN + "\n[+] Top source IPs:" + Style.RESET_ALL)
	for ip, count in src_ips.most_common(5):
		print(f"   {ip} -> {count} packets")
		
	print(Fore.GREEN + "\n[+] Top destination IPs:" + Style.RESET_ALL)
	for ip, count in dst_ips.most_common(5):
		print(f"   {ip} -> {count} packets")
		
	print(Fore.GREEN + "\n[+] Protocol distribution:" + Style.RESET_ALL)
	for proto, count in protocol.items():
		print(f"   {proto}: {count}")
		
	# Port Scan Detection
	print(Fore.GREEN + "[+] Potential port scanners:" + Style.RESET_ALL)
	for ip, ports in port_scan_tracker.items():
		if len(ports) > 20:
			print(f"    {ip} scanned {len(ports)} ports")
			
	print(Fore.GREEN + "\nAnalysis Complete\n" + Style.RESET_ALL)
	
	
# Command Dispatcher
def handle_command(command, session_data):
	args = command.strip().split()
	
	if not args:
		return
		
	cmd = args[0].lower()
	
	if cmd == "clear":
		clear()
		
	elif cmd == "load":
		load_file_command(args, session_data)
		
	elif cmd == "exit":
		print("Exiting the shell..")
		exit()
		
	elif cmd == "cd":
		if len(args) < 2:
			print("Usage: cd <directory>")
			return
		try:
			os.chdir(args[1])
		except Exception as e:
			print(f"cd error: {e}")
			
	elif cmd == "analyse":
		analyse_pcap(session_data)
		
	elif cmd == "info":
		session_info(session_data)
		
	else:
		execute_system_command(command)
	
# Main Shell
def run_shell():
	clear()
	banner()
	
	session = PromptSession(
		history = FileHistory(".shell_history")
	)
	
	# autocomplete commands
	completer = WordCompleter(
	["help", "clear", "load", "analyse", "cd", "info", "exit"],
	ignore_case=True
	)
	
	session_data = {
	"pcap": None
	}
	
	while True:
		current_dir = os.getcwd()
	
		try:
			# dynamic prompt
			if session_data["pcap"]:
				prompt = f"{current_dir} (loaded)> "
			else:
				prompt = f"{current_dir}> "
				
			user_input = session.prompt(prompt, completer=completer)
			handle_command(user_input, session_data)
			
		except KeyboardInterrupt:
			break
			
if __name__ == "__main__":
	run_shell()
	
	
	
	
	
	
	
	
	
	
	
	
	
	
	
	
	
	
	
	
