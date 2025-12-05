import boto3
import json

def get_iam_graph():
    iam = boto3.client('iam')
    print("--- STARTING DEEP SCAN (Including Hidden Inline Policies) ---")
    
    nodes = []
    links = []
    added_ids = set()

    def add_node(id, type, risk_level=1):
        # risk_level: 1=Low, 2=Medium, 3=High (Admin)
        if id not in added_ids:
            nodes.append({
                "id": id, 
                "group": type, 
                "val": risk_level  # Used for size in the visualizer
            })
            added_ids.add(id)

    try:
        response = iam.list_users()
    except Exception as e:
        print("Error: Could not list users. Check API keys.")
        return

    for user in response['Users']:
        user_name = user['UserName']
        print(f"Scanning User: {user_name}")
        add_node(user_name, "user", risk_level=5) # Users are big nodes
        
        # 1. Get Groups
        try:
            groups = iam.list_groups_for_user(UserName=user_name)
            for group in groups['Groups']:
                group_name = group['GroupName']
                links.append({"source": user_name, "target": group_name})
                add_node(group_name, "group", risk_level=3)
                
                # 1a. Group Managed Policies
                g_policies = iam.list_attached_group_policies(GroupName=group_name)
                for policy in g_policies['AttachedPolicies']:
                    p_name = policy['PolicyName']
                    risk = 10 if "Admin" in p_name else 2
                    links.append({"source": group_name, "target": p_name})
                    add_node(p_name, "policy_managed", risk)

                # 1b. [NEW] Group INLINE Policies (Hidden)
                g_inline = iam.list_group_policies(GroupName=group_name)
                for p_name in g_inline['PolicyNames']:
                    p_full_name = f"{group_name}:{p_name}" # Unique name
                    links.append({"source": group_name, "target": p_full_name})
                    add_node(p_full_name, "policy_inline", risk_level=2)

        except Exception as e:
            print(f"  Error on groups: {e}")

        # 2. Get User Managed Policies
        try:
            u_policies = iam.list_attached_user_policies(UserName=user_name)
            for policy in u_policies['AttachedPolicies']:
                p_name = policy['PolicyName']
                risk = 10 if "Admin" in p_name else 2
                links.append({"source": user_name, "target": p_name})
                add_node(p_name, "policy_managed", risk)
        except Exception as e:
            print(f"  Error on user policies: {e}")

        # 3. [NEW] Get User INLINE Policies (Hidden Risks)
        try:
            u_inline = iam.list_user_policies(UserName=user_name)
            for p_name in u_inline['PolicyNames']:
                p_full_name = f"{user_name}:{p_name}"
                links.append({"source": user_name, "target": p_full_name})
                add_node(p_full_name, "policy_inline", risk_level=2)
        except Exception as e:
            print(f"  Error on inline policies: {e}")

    # Save to JSON
    data = {"nodes": nodes, "links": links}
    with open('iam_data.json', 'w') as f:
        json.dump(data, f, indent=4)
    print("--- SCAN COMPLETE: iam_data.json updated ---")

if __name__ == "__main__":
    get_iam_graph()
